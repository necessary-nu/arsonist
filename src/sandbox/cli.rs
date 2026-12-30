//! CLI argument parsing and execution helpers for `arsonist serve`,
//! `arsonist run`, and `arsonist volume`.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{
    config::Config,
    sandbox::{
        daemon::{Client, Limits},
        io::{BridgeSpec, GuestEndpoint, MAX_FRAME},
        network::NetworkMode,
        runtime::{InlineFile, RunIo, RunRequest, SandboxManager, StdinInput},
        trust::Access,
        volumes::{VolumeMount, VolumeStore, validate_name},
    },
    signals::Signals,
};

// [spec:ars:req:sandbox.daemon]
pub fn parse_env_arg(raw: &str) -> Result<(String, String)> {
    let (key, value) = raw
        .split_once('=')
        .with_context(|| format!("--env {raw:?}: expected KEY=VALUE"))?;
    ensure!(!key.is_empty(), "--env {raw:?}: key must be nonempty");
    Ok((key.to_owned(), value.to_owned()))
}

// [spec:ars:req:sandbox.daemon]
pub fn parse_volume_arg(raw: &str) -> Result<VolumeMount> {
    let parts: Vec<&str> = raw.split(':').collect();
    match parts.as_slice() {
        [name, guest_path] => {
            validate_name(name)?;
            Ok(VolumeMount {
                name: (*name).to_owned(),
                guest_path: (*guest_path).to_owned(),
                size_mib: 1024,
            })
        }
        [name, guest_path, size] => {
            validate_name(name)?;
            let size_mib: u64 = size
                .parse()
                .with_context(|| format!("--volume {raw:?}: invalid size_mib {size:?}"))?;
            Ok(VolumeMount {
                name: (*name).to_owned(),
                guest_path: (*guest_path).to_owned(),
                size_mib,
            })
        }
        _ => bail!("--volume {raw:?}: expected NAME:GUEST_PATH[:SIZE_MIB]"),
    }
}

// [spec:ars:req:sandbox.daemon]
pub fn parse_bridge_arg(raw: &str) -> Result<BridgeSpec> {
    let parts: Vec<&str> = raw.splitn(3, ':').collect();
    let [name, kind, target] = parts.as_slice() else {
        bail!("--bridge {raw:?}: expected NAME:tcp:PORT or NAME:unix:GUEST_PATH");
    };
    let guest = match *kind {
        "tcp" => {
            let port: u16 = target
                .parse()
                .with_context(|| format!("--bridge {raw:?}: invalid TCP port {target:?}"))?;
            GuestEndpoint::Tcp { port }
        }
        "unix" => GuestEndpoint::Unix {
            path: (*target).to_owned(),
        },
        other => bail!("--bridge {raw:?}: unknown kind {other:?} (use tcp or unix)"),
    };
    Ok(BridgeSpec {
        name: (*name).to_owned(),
        guest,
    })
}

// [spec:ars:req:sandbox.daemon]
pub fn parse_network_arg(raw: &str) -> Result<NetworkMode> {
    match raw {
        "none" => Ok(NetworkMode::None),
        "egress" => Ok(NetworkMode::Egress),
        other => {
            let Some(rest) = other.strip_prefix("allowlist:") else {
                bail!("--network {raw:?}: expected none, egress, or allowlist:<cidr-or-host>,...");
            };
            let mut cidrs = Vec::new();
            let mut hosts = Vec::new();
            for item in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if item.parse::<crate::sandbox::network::Ipv4Cidr>().is_ok() {
                    cidrs.push(item.to_owned());
                } else {
                    hosts.push(item.to_owned());
                }
            }
            ensure!(
                !cidrs.is_empty() || !hosts.is_empty(),
                "--network {raw:?}: allowlist requires at least one CIDR or hostname"
            );
            Ok(NetworkMode::Allowlist { cidrs, hosts })
        }
    }
}

fn split_colon_fields(raw: &str) -> Vec<&str> {
    let bytes = raw.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let is_drive = i == start + 1
                && bytes[start].is_ascii_alphabetic()
                && matches!(bytes.get(i + 1), Some(b'\\' | b'/'));
            if !is_drive {
                parts.push(&raw[start..i]);
                start = i + 1;
            }
        }
        i += 1;
    }
    parts.push(&raw[start..]);
    parts
}

// [spec:ars:req:sandbox.daemon]
pub fn parse_file_arg(raw: &str) -> Result<InlineFile> {
    let parts = split_colon_fields(raw);
    let (host_path, guest_path, mode) = match parts.as_slice() {
        [host, guest] => (*host, *guest, 0o644u32),
        [host, guest, mode_str] => {
            let mode = u32::from_str_radix(mode_str.trim_start_matches("0o"), 8)
                .with_context(|| format!("--file {raw:?}: invalid octal mode {mode_str:?}"))?;
            (*host, *guest, mode)
        }
        _ => bail!("--file {raw:?}: expected HOST_PATH:GUEST_PATH[:OCTAL_MODE]"),
    };
    let bytes =
        fs::read(host_path).with_context(|| format!("reading inline file {host_path:?}"))?;
    Ok(InlineFile {
        guest_path: guest_path.to_owned(),
        content: None,
        content_base64: Some(STANDARD.encode(bytes)),
        mode,
    })
}

pub fn resolve_daemon_socket(
    config_path: &Path,
    explicit: Option<&Path>,
    direct: bool,
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if direct {
        return None;
    }
    let config = Config::load(config_path).ok()?;
    let socket = config.sandbox?.socket;
    socket.exists().then_some(socket)
}

// [spec:ars:req:sandbox.daemon]
// [spec:ars:req:sandbox.daemon.socket-group]
pub fn serve(config_path: &Path, socket_override: Option<&Path>) -> Result<()> {
    let config = Arc::new(Config::load(config_path)?);
    #[cfg(windows)]
    crate::windows::service::check_host_dirs(&config)?;
    let sandbox = config
        .sandbox
        .clone()
        .with_context(|| format!("no [sandbox] table in {}", config_path.display()))?;
    let limits = Limits::from_config(&sandbox);
    let access = Access::from_config(&sandbox);
    let socket = socket_override
        .map(Path::to_path_buf)
        .unwrap_or(sandbox.socket);
    #[cfg(unix)]
    let group = sandbox
        .socket_group
        .as_ref()
        .map(crate::config::SocketGroup::resolve)
        .transpose()?;
    let remote_cfg = config.remote.clone();
    #[cfg(target_os = "linux")]
    let mesh_cfg = config.mesh.clone();
    let config_for_remote = config.clone();
    let manager = Arc::new(SandboxManager::new(config)?);

    let signals = Signals::listen(false)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_sig = shutdown.clone();
    thread::spawn(move || {
        let _ = signals.wait_control(None);
        shutdown_sig.store(true, Ordering::Release);
    });

    // [spec:ars:req:remote.transport.https]
    let remote_thread = match remote_cfg {
        Some(ref remote) if remote.https.is_some() => {
            let https = remote.https.as_ref().expect("checked is_some");
            let handler = Arc::new(crate::remote::BackendRemoteHandler {
                config: config_for_remote.clone(),
                backend: manager.clone(),
            });
            let shutdown_remote = shutdown.clone();
            if https.bind.is_some() {
                let bound = crate::remote::BoundHttpsListener::bind(remote, limits)?;
                Some(
                    thread::Builder::new()
                        .name("arsonist-remote-https-accept".into())
                        .spawn(move || {
                            if let Err(err) = bound.serve_until(handler, shutdown_remote) {
                                crate::warn!("remote HTTPS listener exited with error: {err:#}");
                            }
                        })?,
                )
            } else {
                #[cfg(unix)]
                {
                    let remote_owned = remote.clone();
                    Some(
                        thread::Builder::new()
                            .name("arsonist-remote-unix-accept".into())
                            .spawn(move || {
                                if let Err(err) = crate::remote::https::serve_remote_unix_until(
                                    &remote_owned,
                                    limits,
                                    handler,
                                    shutdown_remote,
                                ) {
                                    crate::warn!("remote Unix listener exited with error: {err:#}");
                                }
                            })?,
                    )
                }
                #[cfg(not(unix))]
                {
                    bail!("remote.https.unix_socket is supported on Unix only");
                }
            }
        }
        _ => None,
    };

    #[cfg(target_os = "linux")]
    let remote_iroh_thread = match (&remote_cfg, &mesh_cfg) {
        (Some(remote), Some(mesh)) if remote.iroh.as_ref().is_some_and(|i| i.enabled) => {
            let remote_owned = remote.clone();
            let mesh_owned = mesh.clone();
            let handler = Arc::new(crate::remote::BackendRemoteHandler {
                config: config_for_remote.clone(),
                backend: manager.clone(),
            });
            let shutdown_iroh = shutdown.clone();
            Some(
                thread::Builder::new()
                    .name("arsonist-remote-iroh".into())
                    .spawn(move || {
                        let rt = match tokio::runtime::Builder::new_multi_thread()
                            .worker_threads(2)
                            .enable_all()
                            .build()
                        {
                            Ok(rt) => rt,
                            Err(err) => {
                                crate::warn!("remote iroh runtime init failed: {err:#}");
                                return;
                            }
                        };
                        rt.block_on(async move {
                            match crate::remote::BoundIrohControl::bind_from_config(
                                &remote_owned,
                                &mesh_owned,
                                limits,
                            )
                            .await
                            {
                                Ok(bound) => {
                                    if let Err(err) =
                                        bound.serve_until(handler, shutdown_iroh).await
                                    {
                                        crate::warn!(
                                            "remote iroh control exited with error: {err:#}"
                                        );
                                    }
                                }
                                Err(err) => {
                                    crate::warn!("remote iroh control bind failed: {err:#}");
                                }
                            }
                        });
                    })?,
            )
        }
        _ => None,
    };

    #[cfg(unix)]
    let serve_result = crate::sandbox::daemon::serve_grouped(
        &socket,
        group.as_ref(),
        manager,
        access,
        limits,
        shutdown.clone(),
    );
    #[cfg(not(unix))]
    let serve_result =
        crate::sandbox::daemon::serve_until(&socket, manager, access, limits, shutdown.clone());

    shutdown.store(true, Ordering::Release);
    if let Some(handle) = remote_thread {
        let _ = handle.join();
    }
    #[cfg(target_os = "linux")]
    if let Some(handle) = remote_iroh_thread {
        let _ = handle.join();
    }
    serve_result
}

/// Coordinates `SIGINT`/`SIGTERM` cancellation with asynchronous run-ID
/// discovery: first signal drains, second forces; a signal arriving before the
/// run ID is known fires immediately once the ID arrives.
#[derive(Default)]
struct CancelState {
    run_id: Option<String>,
    signals: u8,
}

impl CancelState {
    fn set_run_id(&mut self, id: String) -> Option<(String, bool)> {
        self.run_id = Some(id.clone());
        (self.signals > 0).then_some((id, self.signals >= 2))
    }

    fn on_signal(&mut self) -> Option<(String, bool)> {
        self.signals = self.signals.saturating_add(1);
        let id = self.run_id.clone()?;
        Some((id, self.signals >= 2))
    }
}

// [spec:ars:req:sandbox.daemon]
pub fn run_command(
    config_path: &Path,
    socket: Option<&Path>,
    direct: bool,
    request: RunRequest,
) -> Result<i32> {
    let signals = Signals::listen(false)?;
    let cancel_state = Arc::new(Mutex::new(CancelState::default()));
    let finished = Arc::new(AtomicBool::new(false));

    let (tx, rx) = mpsc::sync_channel::<StdinInput>(16);
    if request.stdio {
        thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = vec![0u8; MAX_FRAME];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(StdinInput::Eof);
                        break;
                    }
                    Ok(n) => {
                        if tx.send(StdinInput::Data(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    } else {
        let _ = tx.send(StdinInput::Eof);
    }

    let io = RunIo {
        stdin: Some(rx),
        on_stdout: Box::new(|bytes| {
            let mut out = io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }),
        on_stderr: Box::new(|bytes| {
            let mut err = io::stderr().lock();
            let _ = err.write_all(bytes);
            let _ = err.flush();
        }),
    };

    let daemon_sock = resolve_daemon_socket(config_path, socket, direct);
    let direct_manager = if daemon_sock.is_none() {
        let config = Arc::new(Config::load(config_path)?);
        #[cfg(windows)]
        crate::windows::service::check_host_dirs(&config)?;
        Some(Arc::new(SandboxManager::new(config)?))
    } else {
        None
    };

    type CancelFn = Arc<dyn Fn(&str, bool) + Send + Sync>;
    let cancel_fn: CancelFn = match (&daemon_sock, &direct_manager) {
        (Some(sock), _) => {
            let client = Client::new(sock.clone());
            Arc::new(move |id, force| {
                let _ = client.cancel_run(id, force);
            })
        }
        (None, Some(mgr)) => {
            let mgr = mgr.clone();
            Arc::new(move |id, force| {
                let _ = mgr.cancel(id, force);
            })
        }
        (None, None) => unreachable!(),
    };

    let sig_state = cancel_state.clone();
    let sig_done = finished.clone();
    let sig_cancel = cancel_fn.clone();
    let sig_thread = thread::spawn(move || {
        while !sig_done.load(Ordering::Acquire) {
            if let Ok(Some(_)) = signals.wait_control(Some(Duration::from_millis(50))) {
                let action = sig_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_signal();
                if let Some((id, force)) = action {
                    sig_cancel(&id, force);
                }
            }
        }
    });

    let on_id = |id: &str| {
        let action = cancel_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_run_id(id.to_owned());
        if let Some((id, force)) = action {
            cancel_fn(&id, force);
        }
    };

    let result = match (daemon_sock, direct_manager) {
        (Some(sock), _) => Client::new(sock)
            .run_framed_with_id(&request, io, on_id)
            .map(|(_id, code)| code),
        (None, Some(manager)) => manager
            .run_ephemeral(&request, io, on_id)
            .map(|outcome| outcome.exit_code),
        (None, None) => unreachable!(),
    };

    finished.store(true, Ordering::Release);
    let _ = sig_thread.join();
    result
}

// [spec:ars:req:sandbox.daemon]
pub fn list_volumes(
    config_path: &Path,
    socket: Option<&Path>,
    direct: bool,
    json: bool,
) -> Result<()> {
    let volumes = if let Some(sock) = resolve_daemon_socket(config_path, socket, direct) {
        Client::new(sock).list_volumes()?
    } else {
        let config = Config::load(config_path)?;
        VolumeStore::new(&config.state_dir).list()?
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&volumes)?);
    } else if volumes.is_empty() {
        println!("no volumes");
    } else {
        for v in volumes {
            let state = if v.locked { "locked" } else { "idle" };
            println!("{}\t{} bytes\t{state}", v.name, v.bytes);
        }
    }
    Ok(())
}

// [spec:ars:req:sandbox.daemon]
pub fn delete_volume(
    config_path: &Path,
    socket: Option<&Path>,
    direct: bool,
    name: &str,
) -> Result<()> {
    let deleted = if let Some(sock) = resolve_daemon_socket(config_path, socket, direct) {
        Client::new(sock).delete_volume(name)?
    } else {
        let config = Config::load(config_path)?;
        VolumeStore::new(&config.state_dir).delete(name)?
    };
    ensure!(deleted, "volume {name:?} does not exist");
    Ok(())
}

fn require_daemon_socket(config_path: &Path, explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let config = Config::load(config_path)?;
    let sandbox = config
        .sandbox
        .with_context(|| format!("no [sandbox] table in {}", config_path.display()))?;
    Ok(sandbox.socket)
}

// [spec:ars:req:sandbox.daemon]
pub fn list_runs(config_path: &Path, socket: Option<&Path>, json: bool) -> Result<()> {
    let sock = require_daemon_socket(config_path, socket)?;
    let runs = Client::new(sock).list_runs()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&runs)?);
    } else if runs.is_empty() {
        println!("no active runs");
    } else {
        for r in runs {
            let owner = r.owner.as_ref().map_or("-", |o| o.as_str());
            println!("{}\t{}\t{}\t{owner}", r.id, r.slot, r.image);
        }
    }
    Ok(())
}

// [spec:ars:req:sandbox.daemon]
pub fn cancel_run(config_path: &Path, socket: Option<&Path>, id: &str, force: bool) -> Result<()> {
    let sock = require_daemon_socket(config_path, socket)?;
    let cancelled = Client::new(sock).cancel_run(id, force)?;
    ensure!(cancelled, "run {id:?} is not active");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runtime::DecodeInlineFile;

    // [spec:ars:req:sandbox.daemon/test]
    #[test]
    fn cli_parsers_handle_sandbox_flags() {
        assert_eq!(parse_env_arg("A=1=2").unwrap(), ("A".into(), "1=2".into()));
        assert!(parse_env_arg("NOEQUALS").is_err());

        let vol = parse_volume_arg("tenant_a:/home/user:256").unwrap();
        assert_eq!(vol.name, "tenant_a");
        assert_eq!(vol.guest_path, "/home/user");
        assert_eq!(vol.size_mib, 256);
        assert_eq!(parse_volume_arg("tenant_b:/data").unwrap().size_mib, 1024);
        assert!(parse_volume_arg("bad").is_err());

        assert_eq!(
            parse_bridge_arg("doop-mcp:tcp:4400").unwrap(),
            BridgeSpec {
                name: "doop-mcp".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
            }
        );
        assert_eq!(
            parse_bridge_arg("sock:unix:/run/mcp.sock").unwrap(),
            BridgeSpec {
                name: "sock".into(),
                guest: GuestEndpoint::Unix {
                    path: "/run/mcp.sock".into()
                },
            }
        );
        assert!(parse_bridge_arg("bad:udp:53").is_err());

        assert_eq!(parse_network_arg("none").unwrap(), NetworkMode::None);
        assert_eq!(parse_network_arg("egress").unwrap(), NetworkMode::Egress);
        assert_eq!(
            parse_network_arg("allowlist:203.0.113.0/24,api.example").unwrap(),
            NetworkMode::Allowlist {
                cidrs: vec!["203.0.113.0/24".into()],
                hosts: vec!["api.example".into()],
            }
        );
        assert!(parse_network_arg("allowlist:").is_err());

        let dir = std::env::temp_dir().join(format!("arsonist-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("cfg.json");
        fs::write(&file, b"{}").unwrap();
        let inline = parse_file_arg(&format!("{}:/etc/cfg.json:0600", file.display())).unwrap();
        assert_eq!(inline.guest_path, "/etc/cfg.json");
        assert_eq!(inline.mode, 0o600);
        assert_eq!(inline.decode().unwrap().data, b"{}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cancel_state_defers_early_signals_and_escalates() {
        let mut s = CancelState::default();
        assert_eq!(s.on_signal(), None);
        assert_eq!(s.set_run_id("run-1".into()), Some(("run-1".into(), false)));
        assert_eq!(s.on_signal(), Some(("run-1".into(), true)));

        let mut early_force = CancelState::default();
        assert_eq!(early_force.on_signal(), None);
        assert_eq!(early_force.on_signal(), None);
        assert_eq!(
            early_force.set_run_id("run-2".into()),
            Some(("run-2".into(), true))
        );
    }
}
