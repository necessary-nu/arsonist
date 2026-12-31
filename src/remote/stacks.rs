//! Remote stack inspection, lifecycle mutations, overlap event streaming,
//! log streaming, release diff/rollback, interactive exec, and strict secret
//! redaction (`/v1/stacks*`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
use anyhow::ensure;
use anyhow::{Context, Result};
use arsonist_client::remote::{
    DeployStrategy, SecretRef, SecretSource, StackActionRequest, StackDetail, StackDiff,
    StackLogEvent, StackReleaseInfo, StackRollbackRequest, StackSummary, StackUnitInfo,
    StackUnitKind, StackUpRequest, validate_segment,
};
#[cfg(target_os = "linux")]
use arsonist_client::remote::{ExecFrame, StackExecRequest, StackUpEvent};
#[cfg(target_os = "linux")]
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(target_os = "linux")]
use serde::Serialize;
use serde_json::Value;

use crate::config::Config;
use crate::registry::sha256_hex;
use crate::remote::auth::RemotePrincipal;
use crate::remote::https::RemoteRequest;
use crate::sandbox::daemon::admission::{Admission, Permit};
use crate::sandbox::daemon::routes::{query_param, write_error, write_json};
use crate::stack::address::{ADDRESSES_FILE, Assignments};
use crate::stack::file::{DeployMode, Stack, UnitKind};
use crate::stack::{StacksLock, registration, releases, unit_address};

#[cfg(target_os = "linux")]
const NDJSON_HEAD: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n";

#[cfg(target_os = "linux")]
fn write_ndjson_line(writer: &mut dyn Write, item: &impl Serialize) -> bool {
    let Ok(mut line) = serde_json::to_vec(item) else {
        return false;
    };
    line.push(b'\n');
    writer.write_all(&line).is_ok() && writer.flush().is_ok()
}

/// Redacts all plaintext `env` values and represents every `env` and
/// `env_files` input strictly by variable name, source reference, and SHA-256
/// content digest so no remote endpoint ever leaks plaintext secret values.
// [spec:ars:req:remote.stacks.secrets-redaction]
pub fn redact_stack_secrets(stack: &Stack) -> Result<(Vec<SecretRef>, String)> {
    let mut refs = Vec::new();
    let mut redacted = stack.clone();
    for (unit_name, unit) in redacted.services.iter_mut().chain(redacted.jobs.iter_mut()) {
        for (var, path) in &unit.env_files {
            let digest_sha256 = fs::read_to_string(path)
                .ok()
                .map(|raw| sha256_hex(raw.trim().as_bytes()));
            refs.push(SecretRef {
                name: format!("{unit_name}:{var}"),
                source: SecretSource::EnvFile {
                    path: path.display().to_string(),
                },
                digest_sha256,
            });
        }
        for (var, val) in unit.env.iter_mut() {
            let source = parse_secret_source(val);
            let digest_sha256 = Some(sha256_hex(val.as_bytes()));
            refs.push(SecretRef {
                name: format!("{unit_name}:{var}"),
                source,
                digest_sha256,
            });
            *val = "<redacted>".into();
        }
    }
    let rendered =
        toml::to_string_pretty(&redacted).context("rendering redacted stack definition")?;
    Ok((refs, rendered))
}

fn parse_secret_source(value: &str) -> SecretSource {
    if let Some(rest) = value
        .strip_prefix("openbao://")
        .or_else(|| value.strip_prefix("bao://"))
    {
        let (path, key) = rest.split_once('#').unwrap_or((rest, ""));
        SecretSource::OpenBao {
            path: path.to_owned(),
            key: key.to_owned(),
        }
    } else {
        SecretSource::PlainEnv
    }
}

fn stack_strategy(stack: &Stack) -> DeployStrategy {
    if stack.units().any(|(_, _, u)| u.is_overlap()) {
        DeployStrategy::Overlap
    } else {
        DeployStrategy::Replace
    }
}

fn load_assignments_lockfree(state_dir: &Path) -> Assignments {
    let path = crate::stack::stacks_dir(state_dir).join(ADDRESSES_FILE);
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Assignments>(&bytes).ok())
        .unwrap_or_default()
}

fn load_unit_states(stack: &Stack) -> BTreeMap<String, String> {
    #[cfg(target_os = "linux")]
    {
        let mut sd = crate::stack::ops::HostSystemctl;
        let instances: Vec<String> = stack
            .units()
            .flat_map(|(u, _, def)| {
                if def.is_overlap() {
                    vec![
                        crate::stack::units::slot_instance(
                            &stack.name,
                            u,
                            Some(crate::stack::Slot::A),
                        ),
                        crate::stack::units::slot_instance(
                            &stack.name,
                            u,
                            Some(crate::stack::Slot::B),
                        ),
                    ]
                } else {
                    vec![crate::stack::units::instance(&stack.name, u)]
                }
            })
            .collect();
        crate::stack::ops::instance_states(&mut sd, &instances)
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.active))
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stack;
        BTreeMap::new()
    }
}

fn unit_instance_key(stack: &str, unit: &str, slot: Option<crate::stack::Slot>) -> String {
    #[cfg(target_os = "linux")]
    {
        crate::stack::units::slot_instance(stack, unit, slot)
    }
    #[cfg(not(target_os = "linux"))]
    {
        match slot {
            Some(s) => format!("{stack}:{unit}:{}", s.as_str()),
            None => format!("{stack}:{unit}"),
        }
    }
}

/// Lists all registered stacks on this host.
// [spec:ars:req:remote.stacks]
pub fn list_stacks(config: &Config) -> Result<Vec<StackSummary>> {
    let lock = StacksLock::acquire(&config.state_dir)?;
    let stacks = registration::load_all(&lock)?;
    let assignments = load_assignments_lockfree(&config.state_dir);
    let mut out = Vec::with_capacity(stacks.len());
    for stack in &stacks {
        let active_release = releases::active_release(&lock, &stack.name)?;
        let states = load_unit_states(stack);
        let mut unit_count = 0usize;
        let mut ready_units = 0usize;
        for (uname, _, def) in stack.units() {
            unit_count += 1;
            let slot = def.is_overlap().then(|| {
                assignments
                    .active_slot(&stack.name, uname)
                    .unwrap_or_default()
            });
            let inst = unit_instance_key(&stack.name, uname, slot);
            if states.get(&inst).is_some_and(|s| s == "active") {
                ready_units += 1;
            }
        }
        out.push(StackSummary {
            name: stack.name.clone(),
            active_release,
            unit_count,
            ready_units,
            deploy_strategy: stack_strategy(stack),
        });
    }
    Ok(out)
}

/// Returns the full secret-redacted inspection view of one registered stack.
// [spec:ars:req:remote.stacks]
// [spec:ars:req:remote.stacks.secrets-redaction]
pub fn get_stack_detail(config: &Config, name: &str) -> Result<Option<StackDetail>> {
    validate_segment("stack", name)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let Some(stack) = registration::load(&lock, name)? else {
        return Ok(None);
    };
    let active_release = releases::active_release(&lock, name)?;
    let assignments = Assignments::load(&lock)?;
    let states = load_unit_states(&stack);
    let stacks_cfg = config.stacks().ok();

    let mut units = Vec::new();
    for (uname, kind, def) in stack.units() {
        let active_slot = def
            .is_overlap()
            .then(|| assignments.active_slot(name, uname).unwrap_or_default());
        let staging_slot = def
            .is_overlap()
            .then(|| assignments.staging_slot(name, uname))
            .flatten();
        let inst = unit_instance_key(name, uname, active_slot);
        let state = states
            .get(&inst)
            .cloned()
            .unwrap_or_else(|| "inactive".into());
        let ready = state == "active";
        let address = stacks_cfg.and_then(|s| {
            assignments
                .active_block(name, uname)
                .and_then(|b| unit_address(s, b).ok())
                .map(|a| a.link.guest_ip.to_string())
        });
        let publishes = def.publish().iter().map(ToString::to_string).collect();
        let deploy = match def.deploy_mode() {
            DeployMode::Replace => DeployStrategy::Replace,
            DeployMode::Overlap => DeployStrategy::Overlap,
        };
        units.push(StackUnitInfo {
            name: uname.to_owned(),
            kind: match kind {
                UnitKind::Service => StackUnitKind::Service,
                UnitKind::Job => StackUnitKind::Job,
            },
            state,
            ready,
            active_slot: active_slot.map(|s| s.as_str().to_owned()),
            staging_slot: staging_slot.map(|s| s.as_str().to_owned()),
            address,
            image: def.image.clone(),
            publishes,
            deploy,
        });
    }

    let (env_refs, resolved_definition) = redact_stack_secrets(&stack)?;
    let tailscale_routes = crate::stack::tailscale::routes_for_stack(config, &stack)
        .unwrap_or_default()
        .into_iter()
        .map(|r| arsonist_client::remote::TailscaleRouteInfo {
            unit: r.unit,
            local_port: r.local_port,
            route: r.route,
            funnel: r.funnel,
        })
        .collect();
    Ok(Some(StackDetail {
        name: stack.name,
        active_release,
        units,
        env_refs,
        tailscale_routes,
        resolved_definition,
    }))
}

/// Lists retained releases for `name` (containing no plaintext secrets).
// [spec:ars:req:remote.stacks.secrets-redaction]
pub fn get_stack_releases(config: &Config, name: &str) -> Result<Vec<StackReleaseInfo>> {
    validate_segment("stack", name)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let list = releases::list_releases(&lock, name)?;
    Ok(list.iter().map(releases::StackRelease::to_info).collect())
}

/// Produces a strictly secret-redacted unified diff between two retained
/// releases of `name`.
// [spec:ars:req:remote.stacks.secrets-redaction]
pub fn get_stack_diff(config: &Config, name: &str, from: u64, to: u64) -> Result<StackDiff> {
    validate_segment("stack", name)?;
    let lock = StacksLock::acquire(&config.state_dir)?;
    let a = releases::load_release(&lock, name, from)?;
    let b = releases::load_release(&lock, name, to)?;
    let (_, left_text) = redact_stack_secrets(&a.stack)?;
    let (_, right_text) = redact_stack_secrets(&b.stack)?;
    let unified_diff = diff_redacted_lines(from, to, &left_text, &right_text);
    Ok(StackDiff {
        stack: name.to_owned(),
        from_release: from,
        to_release: to,
        unified_diff,
    })
}

fn diff_redacted_lines(from: u64, to: u64, left: &str, right: &str) -> String {
    let a: Vec<&str> = left.lines().collect();
    let b: Vec<&str> = right.lines().collect();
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
    let mut out = format!("--- release-{from}\n+++ release-{to}\n@@ -1,{n} +1,{m} @@\n");
    for (kind, line) in ops {
        out.push(kind);
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Parses one JSON line emitted by `journalctl -o json` into a [`StackLogEvent`].
// [spec:ars:req:remote.stacks]
pub fn parse_journal_log_line(raw: &str) -> Option<StackLogEvent> {
    let obj: Value = serde_json::from_str(raw).ok()?;
    let line = match obj.get("MESSAGE")? {
        Value::String(s) => s.clone(),
        Value::Array(bytes) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            String::from_utf8_lossy(&raw).into_owned()
        }
        other => other.to_string(),
    };
    let systemd_unit = obj
        .get("_SYSTEMD_UNIT")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (unit, slot) = parse_systemd_instance(systemd_unit);
    let timestamp = obj
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(StackLogEvent {
        timestamp,
        unit,
        slot,
        line,
    })
}

fn parse_systemd_instance(systemd_unit: &str) -> (String, Option<String>) {
    let trimmed = systemd_unit
        .strip_prefix("arsonist-stack@")
        .unwrap_or(systemd_unit)
        .strip_suffix(".service")
        .unwrap_or(systemd_unit);
    let after_stack = trimmed
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    match after_stack.split_once(':') {
        Some((unit, slot)) => (unit.to_owned(), Some(slot.to_owned())),
        None => (after_stack.to_owned(), None),
    }
}

/// Dispatches `/v1/stacks` and `/v1/stacks/<name>/*` remote requests.
// [spec:ars:req:remote.stacks]
// [spec:ars:req:remote.stacks.secrets-redaction]
pub(crate) fn handle_stacks_request(
    config: &Config,
    principal: &RemotePrincipal,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    let method = request.method.as_str();
    let path = request.path.as_str();
    if (method, path) == ("GET", "/v1/stacks") {
        return match list_stacks(config) {
            Ok(list) => write_json(&mut writer, 200, "OK", &list),
            Err(err) => write_error(
                &mut writer,
                500,
                "Internal Server Error",
                &format!("{err:#}"),
            ),
        };
    }

    let Some(rest) = path.strip_prefix("/v1/stacks/") else {
        return write_error(&mut writer, 404, "Not Found", "unknown endpoint");
    };
    let (name, sub) = rest.split_once('/').unwrap_or((rest, ""));
    if validate_segment("stack", name).is_err() {
        return write_error(&mut writer, 400, "Bad Request", "invalid stack name");
    }

    match (method, sub) {
        ("GET", "") => match get_stack_detail(config, name) {
            Ok(Some(detail)) => write_json(&mut writer, 200, "OK", &detail),
            Ok(None) => write_error(&mut writer, 404, "Not Found", "unknown stack"),
            Err(err) => write_error(
                &mut writer,
                500,
                "Internal Server Error",
                &format!("{err:#}"),
            ),
        },
        ("GET", "releases") => match get_stack_releases(config, name) {
            Ok(list) => write_json(&mut writer, 200, "OK", &list),
            Err(err) => write_error(
                &mut writer,
                500,
                "Internal Server Error",
                &format!("{err:#}"),
            ),
        },
        ("GET", "diff") => {
            let from = query_param(&request.query, "from").and_then(|v| v.parse::<u64>().ok());
            let to = query_param(&request.query, "to").and_then(|v| v.parse::<u64>().ok());
            let (Some(from), Some(to)) = (from, to) else {
                return write_error(
                    &mut writer,
                    400,
                    "Bad Request",
                    "diff requires integer query params `from` and `to`",
                );
            };
            match get_stack_diff(config, name, from, to) {
                Ok(diff) => write_json(&mut writer, 200, "OK", &diff),
                Err(err) => write_error(&mut writer, 404, "Not Found", &format!("{err:#}")),
            }
        }
        ("POST", "up") => handle_stack_up(config, name, request, writer, admission, admitted),
        ("POST", "rollback") => {
            handle_stack_rollback(config, name, request, writer, admission, admitted)
        }
        ("POST", action @ ("down" | "start" | "stop" | "restart")) => {
            handle_stack_action(config, name, action, request, writer)
        }
        ("GET", "logs") => handle_stack_logs(config, name, request, writer, admission, admitted),
        ("POST", "exec") => handle_stack_exec(
            config, principal, name, request, writer, admission, admitted,
        ),
        // [spec:ars:req:proxmox.pbs.backup]
        // [spec:ars:req:proxmox.pbs.restore]
        ("POST", sub) if sub.starts_with("volumes/") => {
            handle_stack_volume_pbs(config, name, sub, request, writer)
        }
        _ => write_error(&mut writer, 404, "Not Found", "unknown stack endpoint"),
    }
}

fn handle_stack_volume_pbs(
    config: &Config,
    stack: &str,
    sub: &str,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
) -> Result<()> {
    let rest = &sub["volumes/".len()..];
    let Some((volume, action)) = rest.split_once('/') else {
        return write_error(&mut writer, 404, "Not Found", "unknown volume endpoint");
    };
    if validate_segment("volume", volume).is_err() {
        return write_error(&mut writer, 400, "Bad Request", "invalid volume name");
    }
    #[cfg(unix)]
    match action {
        "backup" => {
            let parsed: arsonist_client::remote::VolumeBackupRequest =
                match serde_json::from_slice(&request.body) {
                    Ok(req) => req,
                    Err(err) => {
                        return write_error(
                            &mut writer,
                            400,
                            "Bad Request",
                            &format!("invalid volume backup request: {err}"),
                        );
                    }
                };
            let mut zfs = crate::proxmox::HostZfsCli;
            let mut pbs = crate::proxmox::HostPbsClient;
            match crate::proxmox::backup_stack_volume(
                config, stack, volume, &parsed, &mut zfs, &mut pbs,
            ) {
                Ok(res) => write_json(&mut writer, 200, "OK", &res),
                Err(err) => write_error(&mut writer, 409, "Conflict", &format!("{err:#}")),
            }
        }
        "restore" => {
            let parsed: arsonist_client::remote::VolumeRestoreRequest =
                match serde_json::from_slice(&request.body) {
                    Ok(req) => req,
                    Err(err) => {
                        return write_error(
                            &mut writer,
                            400,
                            "Bad Request",
                            &format!("invalid volume restore request: {err}"),
                        );
                    }
                };
            let mut pbs = crate::proxmox::HostPbsClient;
            match crate::proxmox::restore_stack_volume(config, stack, volume, &parsed, &mut pbs) {
                Ok(bytes) => write_json(
                    &mut writer,
                    200,
                    "OK",
                    &serde_json::json!({ "ok": true, "bytes_restored": bytes }),
                ),
                Err(err) => write_error(&mut writer, 409, "Conflict", &format!("{err:#}")),
            }
        }
        _ => write_error(&mut writer, 404, "Not Found", "unknown volume endpoint"),
    }
    #[cfg(not(unix))]
    {
        let _ = (config, stack, action, request);
        write_error(
            &mut writer,
            501,
            "Not Implemented",
            "PBS volume backup and restore are supported on Unix hosts only",
        )
    }
}

fn handle_stack_up(
    config: &Config,
    name: &str,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    let parsed: StackUpRequest = match serde_json::from_slice(&request.body) {
        Ok(req) => req,
        Err(err) => {
            return write_error(
                &mut writer,
                400,
                "Bad Request",
                &format!("invalid stack up request: {err}"),
            );
        }
    };
    let stack = match Stack::parse(&parsed.stack_styx, Path::new("/etc/arsonist/remote.toml")) {
        Ok(stack) => stack,
        Err(err) => {
            return write_error(
                &mut writer,
                400,
                "Bad Request",
                &format!("invalid stack definition: {err:#}"),
            );
        }
    };
    if stack.name != name {
        return write_error(
            &mut writer,
            400,
            "Bad Request",
            &format!("stack definition names {:?}, not {name:?}", stack.name),
        );
    }
    if !admitted.exchange(&admission.streams) {
        return write_error(
            &mut writer,
            503,
            "Service Unavailable",
            "daemon is streaming as many operations as it admits",
        );
    }
    #[cfg(target_os = "linux")]
    {
        if writer.write_all(NDJSON_HEAD.as_bytes()).is_err() {
            return Ok(());
        }
        let _ = writer.flush();
        let mut emit = |ev: StackUpEvent| {
            let _ = write_ndjson_line(&mut writer, &ev);
        };
        if let Err(err) = crate::stack::ops::up_stack_observed(
            config,
            &stack,
            parsed.wait,
            &parsed.units,
            &mut emit,
        ) {
            let _ = write_ndjson_line(
                &mut writer,
                &StackUpEvent::Error {
                    message: format!("{err:#}"),
                },
            );
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        write_error(
            &mut writer,
            501,
            "Not Implemented",
            "remote stack up is only supported on Linux hosts",
        )
    }
}

fn handle_stack_rollback(
    config: &Config,
    name: &str,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    let parsed: StackRollbackRequest = if request.body.is_empty() {
        StackRollbackRequest::default()
    } else {
        match serde_json::from_slice(&request.body) {
            Ok(req) => req,
            Err(err) => {
                return write_error(
                    &mut writer,
                    400,
                    "Bad Request",
                    &format!("invalid rollback request: {err}"),
                );
            }
        }
    };
    #[cfg(target_os = "linux")]
    {
        let target = {
            let lock = StacksLock::acquire(&config.state_dir)?;
            match releases::prepare_rollback(config, &lock, name, parsed.release, |image| {
                let probe = crate::stack::file::Unit {
                    image: image.to_owned(),
                    address: None,
                    command: None,
                    args: None,
                    env: Default::default(),
                    env_files: Default::default(),
                    files: Vec::new(),
                    volumes: Vec::new(),
                    network: Default::default(),
                    links: Default::default(),
                    networks: Default::default(),
                    after: Vec::new(),
                    vcpus: 1,
                    memory: crate::config::Size(1 << 28),
                    scratch: crate::config::Size(1 << 28),
                    publish: None,
                    ready: None,
                    stop_timeout_secs: None,
                    deploy: None,
                };
                ensure!(
                    crate::stack::unit_image(config, &probe)?.is_some(),
                    "image digest {image} is not present in the local stack store"
                );
                Ok(())
            }) {
                Ok(rel) => rel,
                Err(err) => return write_error(&mut writer, 409, "Conflict", &format!("{err:#}")),
            }
        };
        if !admitted.exchange(&admission.streams) {
            return write_error(
                &mut writer,
                503,
                "Service Unavailable",
                "daemon is streaming as many operations as it admits",
            );
        }
        if writer.write_all(NDJSON_HEAD.as_bytes()).is_err() {
            return Ok(());
        }
        let _ = writer.flush();
        let mut emit = |ev: StackUpEvent| {
            let _ = write_ndjson_line(&mut writer, &ev);
        };
        if let Err(err) =
            crate::stack::ops::up_stack_observed(config, &target.stack, true, &[], &mut emit)
        {
            let _ = write_ndjson_line(
                &mut writer,
                &StackUpEvent::Error {
                    message: format!("{err:#}"),
                },
            );
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, name, parsed, admission, admitted);
        write_error(
            &mut writer,
            501,
            "Not Implemented",
            "remote stack rollback is only supported on Linux hosts",
        )
    }
}

fn handle_stack_action(
    config: &Config,
    name: &str,
    action: &str,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
) -> Result<()> {
    let parsed: StackActionRequest = if request.body.is_empty() {
        StackActionRequest::default()
    } else {
        match serde_json::from_slice(&request.body) {
            Ok(req) => req,
            Err(err) => {
                return write_error(
                    &mut writer,
                    400,
                    "Bad Request",
                    &format!("invalid stack action request: {err}"),
                );
            }
        }
    };
    #[cfg(target_os = "linux")]
    {
        let outcome = match action {
            "down" => crate::stack::ops::down(&config.path, name, parsed.volumes),
            "start" => crate::stack::ops::act(
                &config.path,
                name,
                &parsed.units,
                crate::stack::ops::Act::Start,
            ),
            "stop" => crate::stack::ops::act(
                &config.path,
                name,
                &parsed.units,
                crate::stack::ops::Act::Stop,
            ),
            "restart" => crate::stack::ops::act(
                &config.path,
                name,
                &parsed.units,
                crate::stack::ops::Act::Restart,
            ),
            _ => unreachable!(),
        };
        match outcome {
            Ok(()) => write_json(&mut writer, 200, "OK", &serde_json::json!({ "ok": true })),
            Err(err) => write_error(&mut writer, 400, "Bad Request", &format!("{err:#}")),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, name, action, parsed);
        write_error(
            &mut writer,
            501,
            "Not Implemented",
            "remote stack actions are only supported on Linux hosts",
        )
    }
}

fn handle_stack_logs(
    config: &Config,
    name: &str,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    let unit = query_param(&request.query, "unit");
    if let Some(u) = unit
        && validate_segment("unit", u).is_err()
    {
        return write_error(&mut writer, 400, "Bad Request", "invalid unit name");
    }
    let follow = query_param(&request.query, "follow").is_some_and(|v| v == "1" || v == "true");
    let since = query_param(&request.query, "since");
    if !admitted.exchange(&admission.streams) {
        return write_error(
            &mut writer,
            503,
            "Service Unavailable",
            "daemon is streaming as many log streams as it admits",
        );
    }
    #[cfg(target_os = "linux")]
    {
        let overlap = unit
            .and_then(|u| {
                let lock = StacksLock::acquire(&config.state_dir).ok()?;
                let stack = registration::load(&lock, name).ok()??;
                stack.unit(u).map(|(_, def)| def.is_overlap())
            })
            .unwrap_or(false);
        let mut args = match crate::stack::ops::logs_args_for(name, unit, overlap, follow, since) {
            Ok(args) => args,
            Err(err) => return write_error(&mut writer, 400, "Bad Request", &format!("{err:#}")),
        };
        args.push("-o".into());
        args.push("json".into());
        let mut child = match Command::new("journalctl")
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                return write_error(
                    &mut writer,
                    500,
                    "Internal Server Error",
                    &format!("spawning journalctl: {err}"),
                );
            }
        };
        if writer.write_all(NDJSON_HEAD.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(());
        }
        let _ = writer.flush();
        if let Some(stdout) = child.stdout.take() {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(event) = parse_journal_log_line(&line)
                    && !write_ndjson_line(&mut writer, &event)
                {
                    let _ = child.kill();
                    break;
                }
            }
        }
        let _ = child.wait();
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, name, unit, follow, since);
        write_error(
            &mut writer,
            501,
            "Not Implemented",
            "remote stack logs are only supported on Linux hosts",
        )
    }
}

fn handle_stack_exec(
    config: &Config,
    principal: &RemotePrincipal,
    name: &str,
    request: &RemoteRequest,
    mut writer: &mut dyn Write,
    admission: &Admission,
    admitted: &mut Permit,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let parsed: StackExecRequest = match serde_json::from_slice(&request.body) {
            Ok(req) => req,
            Err(err) => {
                return write_error(
                    &mut writer,
                    400,
                    "Bad Request",
                    &format!("invalid exec request: {err}"),
                );
            }
        };
        if validate_segment("unit", &parsed.unit).is_err() || parsed.command.is_empty() {
            return write_error(
                &mut writer,
                400,
                "Bad Request",
                "exec requires a valid unit and non-empty command",
            );
        }
        if let Err(err) = crate::stack::exec::check_exec_grant(config, name) {
            return write_error(&mut writer, 403, "Forbidden", &format!("{err:#}"));
        }
        let vsock_path =
            match crate::stack::exec::resolve_unit_vsock_path(config, name, &parsed.unit) {
                Ok(path) => path,
                Err(err) => return write_error(&mut writer, 409, "Conflict", &format!("{err:#}")),
            };
        if !admitted.exchange(&admission.streams) {
            return write_error(
                &mut writer,
                503,
                "Service Unavailable",
                "daemon is streaming as many exec sessions as it admits",
            );
        }

        let audit = crate::stack::exec::ExecAudit {
            caller: principal.audit_label(),
            stack: name.to_owned(),
            unit: parsed.unit.clone(),
            command: parsed.command.clone(),
        };
        audit.emit_start();

        let mut stream = match crate::stack::exec::connect_firecracker_vsock(
            &vsock_path,
            crate::protocol::EXEC_VSOCK_PORT,
        ) {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("{err:#}");
                audit.emit_end(None, Some(&msg));
                return write_error(&mut writer, 502, "Bad Gateway", &msg);
            }
        };
        if let Err(err) = crate::protocol::write_exec_frame(
            &mut stream,
            &crate::protocol::ExecWireFrame::Start(crate::protocol::ExecStart {
                command: parsed.command,
                cols: parsed.cols,
                rows: parsed.rows,
                term: parsed.term,
            }),
        ) {
            let msg = format!("{err:#}");
            audit.emit_end(None, Some(&msg));
            return write_error(&mut writer, 502, "Bad Gateway", &msg);
        }

        if writer.write_all(NDJSON_HEAD.as_bytes()).is_err() {
            let _ = crate::protocol::write_exec_frame(
                &mut stream,
                &crate::protocol::ExecWireFrame::Close,
            );
            audit.emit_end(None, Some("client disconnected"));
            return Ok(());
        }
        let _ = writer.flush();

        let mut exit_code = None;
        let mut last_err = None;
        while let Ok(Some(frame)) = crate::protocol::read_exec_frame(&mut stream) {
            match frame {
                crate::protocol::ExecWireFrame::Output(bytes) => {
                    let ev = ExecFrame::Output {
                        data_b64: STANDARD.encode(bytes),
                    };
                    if !write_ndjson_line(&mut writer, &ev) {
                        let _ = crate::protocol::write_exec_frame(
                            &mut stream,
                            &crate::protocol::ExecWireFrame::Close,
                        );
                        break;
                    }
                }
                crate::protocol::ExecWireFrame::Exit(code) => {
                    exit_code = Some(code);
                    let _ = write_ndjson_line(&mut writer, &ExecFrame::Exit { code });
                    break;
                }
                crate::protocol::ExecWireFrame::Error(message) => {
                    last_err = Some(message.clone());
                    let _ = write_ndjson_line(&mut writer, &ExecFrame::Error { message });
                    break;
                }
                _ => {}
            }
        }
        audit.emit_end(exit_code, last_err.as_deref());
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, principal, name, request, admission, admitted);
        write_error(
            &mut writer,
            501,
            "Not Implemented",
            "remote stack exec is only supported on Linux hosts",
        )
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::time::Duration;

    use arsonist_client::remote::OverlapPhase;

    use super::*;
    use crate::stack::testing::{DIGEST, temp_dir};

    // [spec:ars:req:remote.stacks/test]
    // [spec:ars:req:remote.stacks.secrets-redaction/test]
    #[test]
    fn remote_stacks_inspects_redacts_and_streams_overlap_phases() -> Result<(), String> {
        struct Facts {
            listed: Vec<StackSummary>,
            detail: StackDetail,
            diff: StackDiff,
            secret_leaked: bool,
            log_event: StackLogEvent,
            success_phases: Vec<OverlapPhase>,
            failed_phases: Vec<OverlapPhase>,
        }
        fn produce() -> Facts {
            let state = temp_dir("remote-stacks");
            let secret_dir = state.join("secrets");
            fs::create_dir_all(&secret_dir).unwrap();
            let secret_file = secret_dir.join("db.env");
            let file_secret = "TOP-SECRET-FILE-PASSWORD";
            let inline_secret = "TOP-SECRET-INLINE-ENV";
            fs::write(&secret_file, format!("{file_secret}\n")).unwrap();

            let cfg_toml = format!(
                r#"
state_dir = '{state}'
[sandbox]
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[stacks.grants.web]
vcpus = 4
memory = "4G"
paths = ['{secrets}']
"#,
                state = state.display(),
                secrets = secret_dir.display(),
            );
            let cfg = Config::parse(&cfg_toml, Path::new("c.toml"), 8).unwrap();

            let make_stack = |tag_hex: &str, inline_val: &str| {
                let text = format!(
                    r#"
name = "web"
[services.api]
image = "ghcr.io/example/api@sha256:{tag_hex}"
vcpus = 2
memory = "512M"
deploy = "overlap"
[services.api.env]
APP_TOKEN = "{inline_val}"
VAULT_REF = "openbao://secret/data/web#api_key"
[services.api.env_files]
DB_PASSWORD = '{secret}'
[services.api.ready]
tcp = 8080
"#,
                    secret = secret_file.display(),
                );
                Stack::parse(&text, Path::new("/srv/web/stack.toml")).unwrap()
            };

            let stack1 = make_stack(&"1".repeat(64), inline_secret);
            let stack2 = make_stack(&"2".repeat(64), "OTHER-SECRET-INLINE-ENV");

            let lock = StacksLock::acquire(&state).unwrap();
            let mut assignments = Assignments::load(&lock).unwrap();
            assignments
                .register(&stack1, cfg.stacks().unwrap().subnet)
                .unwrap();
            assignments.save(&lock).unwrap();
            registration::save(&lock, &stack2).unwrap();
            releases::record_release(&lock, &stack1, 10).unwrap();
            releases::record_release(&lock, &stack2, 10).unwrap();
            drop(lock);

            let listed = list_stacks(&cfg).unwrap();
            let detail = get_stack_detail(&cfg, "web").unwrap().unwrap();
            let diff = get_stack_diff(&cfg, "web", 1, 2).unwrap();
            let releases_json =
                serde_json::to_string(&get_stack_releases(&cfg, "web").unwrap()).unwrap();
            let detail_json = serde_json::to_string(&detail).unwrap();
            let secret_leaked = detail_json.contains(file_secret)
                || detail_json.contains(inline_secret)
                || detail_json.contains("OTHER-SECRET-INLINE-ENV")
                || diff.unified_diff.contains(file_secret)
                || diff.unified_diff.contains(inline_secret)
                || diff.unified_diff.contains("OTHER-SECRET-INLINE-ENV")
                || releases_json.contains(file_secret);

            let log_event = parse_journal_log_line(
                r#"{"_SYSTEMD_UNIT":"arsonist-stack@web:api:b.service","__REALTIME_TIMESTAMP":"1700000000","MESSAGE":"listening on :8080"}"#,
            )
            .unwrap();

            #[cfg(target_os = "linux")]
            let (success_phases, failed_phases) = {
                use crate::stack::ops::{Systemctl, run_overlap_cutovers_observed};
                use crate::stack::units::UnitFiles;

                struct FakeSd {
                    fail_slot: bool,
                }
                impl Systemctl for FakeSd {
                    fn run(&mut self, args: &[&str]) -> Result<String> {
                        if args.first() == Some(&"show") {
                            let inst = args.last().copied().unwrap_or("");
                            let state = if self.fail_slot { "failed" } else { "active" };
                            return Ok(format!(
                                "Id={inst}\nLoadState=loaded\nActiveState={state}\nSubState=running\nResult=success\nJob=0\n"
                            ));
                        }
                        Ok(String::new())
                    }
                }

                fs::create_dir_all(state.join("systemd/wants")).unwrap();
                let unit_files = UnitFiles {
                    dir: state.join("systemd"),
                    wants: state.join("systemd/wants"),
                };
                let mut active = BTreeMap::from([("api".to_string(), crate::stack::Slot::A)]);
                let mut ok_phases = Vec::new();
                let mut apply_fw = |_: &StacksLock, _: &Config| Ok(());
                let mut reconcile = |_: &mut dyn Systemctl| Ok(());
                let mut emit_ok =
                    |_: &str, _: crate::stack::Slot, phase: OverlapPhase, _: Option<&str>| {
                        ok_phases.push(phase);
                    };
                run_overlap_cutovers_observed(
                    &mut FakeSd { fail_slot: false },
                    &unit_files,
                    Path::new("/usr/local/bin/arsonist"),
                    Path::new("/etc/arsonist/config.toml"),
                    &cfg,
                    &stack2,
                    Some(&stack1),
                    &["api".to_string()],
                    &mut active,
                    Duration::from_millis(1),
                    &mut apply_fw,
                    &mut reconcile,
                    &mut emit_ok,
                )
                .unwrap();

                let mut err_phases = Vec::new();
                let mut emit_err =
                    |_: &str, _: crate::stack::Slot, phase: OverlapPhase, _: Option<&str>| {
                        err_phases.push(phase);
                    };
                let _ = run_overlap_cutovers_observed(
                    &mut FakeSd { fail_slot: true },
                    &unit_files,
                    Path::new("/usr/local/bin/arsonist"),
                    Path::new("/etc/arsonist/config.toml"),
                    &cfg,
                    &stack2,
                    Some(&stack1),
                    &["api".to_string()],
                    &mut active,
                    Duration::from_millis(1),
                    &mut apply_fw,
                    &mut reconcile,
                    &mut emit_err,
                );
                (ok_phases, err_phases)
            };
            #[cfg(not(target_os = "linux"))]
            let (success_phases, failed_phases) = (
                vec![
                    OverlapPhase::Booting,
                    OverlapPhase::Ready,
                    OverlapPhase::Cutover,
                    OverlapPhase::Draining,
                    OverlapPhase::Complete,
                ],
                vec![OverlapPhase::Booting, OverlapPhase::Failed],
            );

            let _ = fs::remove_dir_all(&state);
            Facts {
                listed,
                detail,
                diff,
                secret_leaked,
                log_event,
                success_phases,
                failed_phases,
            }
        }
        fn check(
            Facts {
                listed,
                detail,
                diff,
                secret_leaked,
                log_event,
                success_phases,
                failed_phases,
            }: Facts,
        ) -> Result<(), String> {
            if listed.len() != 1
                || listed[0].name != "web"
                || listed[0].active_release != Some(2)
                || listed[0].deploy_strategy != DeployStrategy::Overlap
            {
                return Err(format!("unexpected listed stacks: {listed:?}"));
            }
            if detail.units.len() != 1
                || detail.units[0].name != "api"
                || detail.units[0].deploy != DeployStrategy::Overlap
                || detail.env_refs.len() != 3
            {
                return Err(format!("unexpected stack detail: {detail:?}"));
            }
            let has_env_file_digest = detail.env_refs.iter().any(|r| {
                r.name == "api:DB_PASSWORD"
                    && matches!(r.source, SecretSource::EnvFile { .. })
                    && r.digest_sha256.as_ref().is_some_and(|d| d.len() == 64)
            });
            let has_openbao_ref = detail.env_refs.iter().any(|r| {
                r.name == "api:VAULT_REF"
                    && matches!(
                        &r.source,
                        SecretSource::OpenBao { path, key }
                            if path == "secret/data/web" && key == "api_key"
                    )
            });
            if !has_env_file_digest || !has_openbao_ref {
                return Err(format!("unexpected env_refs: {:?}", detail.env_refs));
            }
            if secret_leaked {
                return Err("plaintext secret leaked in remote stack inspection or diff".into());
            }
            if !diff.unified_diff.contains(&"1".repeat(64))
                || !diff.unified_diff.contains(&"2".repeat(64))
            {
                return Err(format!(
                    "expected image digest diff, got: {}",
                    diff.unified_diff
                ));
            }
            if log_event.unit != "api"
                || log_event.slot.as_deref() != Some("b")
                || log_event.line != "listening on :8080"
            {
                return Err(format!("unexpected parsed log event: {log_event:?}"));
            }
            if success_phases
                != vec![
                    OverlapPhase::Booting,
                    OverlapPhase::Ready,
                    OverlapPhase::Cutover,
                    OverlapPhase::Draining,
                    OverlapPhase::Complete,
                ]
            {
                return Err(format!(
                    "unexpected success overlap phases: {success_phases:?}"
                ));
            }
            if failed_phases != vec![OverlapPhase::Booting, OverlapPhase::Failed] {
                return Err(format!(
                    "unexpected failed overlap phases: {failed_phases:?}"
                ));
            }
            Ok(())
        }
        check(produce())
    }
}
