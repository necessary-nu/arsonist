//! Stdio relayed in the boot protocol's frames, and scoped host-service
//! bridges, shared by the Linux (Firecracker vsock) and macOS (Crabapple
//! Link) backends.

#[cfg(unix)]
use std::os::unix::{
    fs::PermissionsExt,
    net::{UnixListener, UnixStream},
    process::ExitStatusExt,
};
#[cfg(unix)]
use std::time::Duration;
use std::{
    collections::HashSet,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    path::PathBuf,
    process::{Child, ExitStatus},
    sync::{Arc, Mutex},
    thread,
};
#[cfg(unix)]
use std::{
    fs,
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail, ensure};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

pub use arsonist_boot::{
    BRIDGE_VSOCK_BASE, GuestEndpoint, MAX_FRAME, STDIO_VSOCK_PORT, StdioFrame, read_frame,
    write_frame,
};

pub fn status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return 128 + signal;
    }
    1
}

/// Relay a guest child's stdin/stdout/stderr over framed stdio streams,
/// flushing stdout and stderr before writing `StdioFrame::Exit`.
// [spec:ars:req:sandbox.stdio]
pub fn relay_child_stdio<R, W>(
    child: &mut Child,
    mut from_host: R,
    to_host: W,
) -> Result<ExitStatus>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let mut child_stdin = child.stdin.take().context("child stdin not piped")?;
    let mut child_stdout = child.stdout.take().context("child stdout not piped")?;
    let mut child_stderr = child.stderr.take().context("child stderr not piped")?;

    let stdin_thread = thread::spawn(move || {
        while let Ok(Some(frame)) = read_frame(&mut from_host) {
            match frame {
                StdioFrame::Stdin(bytes) => {
                    if child_stdin.write_all(&bytes).is_err() || child_stdin.flush().is_err() {
                        break;
                    }
                }
                StdioFrame::StdinEof => break,
                _ => {}
            }
        }
        drop(child_stdin);
    });

    let sink = Arc::new(Mutex::new(to_host));
    let out_sink = sink.clone();
    let stdout_thread = thread::spawn(move || {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            match child_stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = out_sink.lock().unwrap_or_else(|e| e.into_inner());
                    if write_frame(&mut *guard, &StdioFrame::Stdout(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let err_sink = sink.clone();
    let stderr_thread = thread::spawn(move || {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            match child_stderr.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = err_sink.lock().unwrap_or_else(|e| e.into_inner());
                    if write_frame(&mut *guard, &StdioFrame::Stderr(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let status = child.wait().context("waiting for guest process")?;
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    {
        let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
        let _ = write_frame(&mut *guard, &StdioFrame::Exit(status_code(status)));
    }
    drop(stdin_thread);
    Ok(status)
}

/// Host target allowed by `[sandbox.bridges]` in config.
// [spec:ars:req:sandbox.bridges]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostEndpoint {
    Unix { path: PathBuf },
    Tcp { port: u16 },
}

/// Caller request binding a host allowlisted bridge name to a guest endpoint.
// [spec:ars:req:sandbox.bridges]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeSpec {
    pub name: String,
    pub guest: GuestEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBridge {
    pub name: String,
    pub guest: GuestEndpoint,
    pub host: HostEndpoint,
}

// [spec:ars:req:sandbox.bridges]
pub fn validate_host_endpoint(name: &str, endpoint: &HostEndpoint) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
        "sandbox bridge name {name:?}: use 1..=64 lowercase ASCII letters, digits, hyphens or underscores"
    );
    match endpoint {
        HostEndpoint::Unix { path } => {
            ensure!(
                path.is_absolute(),
                "sandbox bridge {name:?}: unix path {} must be absolute",
                path.display()
            );
        }
        HostEndpoint::Tcp { port } => {
            ensure!(
                *port > 0,
                "sandbox bridge {name:?}: loopback TCP port must be nonzero"
            );
        }
    }
    Ok(())
}

// [spec:ars:req:sandbox.bridges]
pub fn resolve_bridges(
    requested: &[BridgeSpec],
    allowlist: &IndexMap<String, HostEndpoint>,
) -> Result<Vec<ResolvedBridge>> {
    let mut seen_guest = HashSet::new();
    let mut resolved = Vec::with_capacity(requested.len());
    for spec in requested {
        let Some(host) = allowlist.get(&spec.name) else {
            bail!("bridge {:?} is not in the host allowlist", spec.name);
        };
        match &spec.guest {
            GuestEndpoint::Unix { path } => {
                ensure!(
                    path.starts_with('/')
                        && path != "/"
                        && !path.split('/').any(|c| c == "." || c == ".."),
                    "bridge {:?}: guest unix path {path:?} must be an absolute path below /",
                    spec.name
                );
            }
            GuestEndpoint::Tcp { port } => {
                ensure!(
                    *port > 0,
                    "bridge {:?}: guest TCP port must be nonzero",
                    spec.name
                );
            }
        }
        ensure!(
            seen_guest.insert(spec.guest.clone()),
            "bridge {:?}: duplicate guest endpoint {:?}",
            spec.name,
            spec.guest
        );
        resolved.push(ResolvedBridge {
            name: spec.name.clone(),
            guest: spec.guest.clone(),
            host: host.clone(),
        });
    }
    Ok(resolved)
}

/// Active host-side listeners for scoped Unix-socket bridge relays (e.g.
/// Firecracker vsock listeners `v.sock_<port>`). Dropping revokes all bridges
/// and shuts down active streams.
// [spec:ars:req:sandbox.bridges]
#[cfg(unix)]
pub struct HostBridgeSet {
    revoked: Arc<AtomicBool>,
    sockets: Vec<PathBuf>,
    active_unix: Arc<Mutex<Vec<UnixStream>>>,
    active_tcp: Arc<Mutex<Vec<TcpStream>>>,
}

#[cfg(unix)]
impl HostBridgeSet {
    pub fn bind_unix_relays(
        entries: &[(PathBuf, HostEndpoint)],
        uid_gid: Option<(u32, u32)>,
    ) -> Result<Self> {
        let revoked = Arc::new(AtomicBool::new(false));
        let active_unix = Arc::new(Mutex::new(Vec::new()));
        let active_tcp = Arc::new(Mutex::new(Vec::new()));
        let mut sockets = Vec::with_capacity(entries.len());

        for (listen_path, target) in entries {
            let _ = fs::remove_file(listen_path);
            let listener = UnixListener::bind(listen_path)
                .with_context(|| format!("listening at {}", listen_path.display()))?;
            if let Some((uid, gid)) = uid_gid {
                std::os::unix::fs::chown(listen_path, Some(uid), Some(gid))?;
            }
            fs::set_permissions(listen_path, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;
            sockets.push(listen_path.clone());

            let revoked = revoked.clone();
            let target = target.clone();
            let active_unix = active_unix.clone();
            let active_tcp = active_tcp.clone();
            thread::spawn(move || {
                while !revoked.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let _ = client.set_nonblocking(false);
                            let target = target.clone();
                            let revoked = revoked.clone();
                            let active_unix = active_unix.clone();
                            let active_tcp = active_tcp.clone();
                            thread::spawn(move || {
                                if !revoked.load(Ordering::Acquire) {
                                    relay_unix_to_host(client, &target, &active_unix, &active_tcp);
                                }
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        Ok(Self {
            revoked,
            sockets,
            active_unix,
            active_tcp,
        })
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        for s in self
            .active_unix
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            let _ = s.shutdown(Shutdown::Both);
        }
        for s in self
            .active_tcp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            let _ = s.shutdown(Shutdown::Both);
        }
        for path in &self.sockets {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
impl Drop for HostBridgeSet {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[cfg(unix)]
fn relay_unix_to_host(
    client: UnixStream,
    target: &HostEndpoint,
    active_unix: &Mutex<Vec<UnixStream>>,
    active_tcp: &Mutex<Vec<TcpStream>>,
) {
    if let Ok(clone) = client.try_clone() {
        active_unix
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(clone);
    }
    match target {
        HostEndpoint::Unix { path } => {
            let Ok(upstream) = UnixStream::connect(path) else {
                return;
            };
            if let Ok(clone) = upstream.try_clone() {
                active_unix
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(clone);
            }
            copy_duplex_unix(client, upstream);
        }
        HostEndpoint::Tcp { port } => {
            let Ok(upstream) = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port))
            else {
                return;
            };
            if let Ok(clone) = upstream.try_clone() {
                active_tcp
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(clone);
            }
            copy_duplex_unix_tcp(client, upstream);
        }
    }
}

/// Bind one guest-side bridge listener (Unix socket mode 0666 or `127.0.0.1:port`)
/// and invoke `on_client` for each accepted client in a background thread.
// [spec:ars:req:sandbox.bridges]
#[cfg(unix)]
pub fn serve_guest_endpoint(
    endpoint: &GuestEndpoint,
    on_unix: impl Fn(UnixStream) + Send + Sync + 'static,
    on_tcp: impl Fn(TcpStream) + Send + Sync + 'static,
) -> Result<()> {
    match endpoint {
        GuestEndpoint::Unix { path } => {
            let p = Path::new(path);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = fs::remove_file(p);
            let listener = UnixListener::bind(p)
                .with_context(|| format!("binding guest bridge socket {path}"))?;
            // Allow non-root OCI users inside the guest to connect.
            fs::set_permissions(p, fs::Permissions::from_mode(0o666))?;
            let on_unix = Arc::new(on_unix);
            thread::spawn(move || {
                for client in listener.incoming().flatten() {
                    let cb = on_unix.clone();
                    thread::spawn(move || cb(client));
                }
            });
        }
        GuestEndpoint::Tcp { port } => {
            let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port))
                .with_context(|| format!("binding guest bridge port 127.0.0.1:{port}"))?;
            let on_tcp = Arc::new(on_tcp);
            thread::spawn(move || {
                for client in listener.incoming().flatten() {
                    let cb = on_tcp.clone();
                    thread::spawn(move || cb(client));
                }
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn copy_duplex_unix(a: UnixStream, b: UnixStream) {
    let (Ok(mut a_r), Ok(mut b_r)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let (mut a_w, mut b_w) = (a, b);
    let t = thread::spawn(move || {
        let _ = io::copy(&mut a_r, &mut b_w);
        let _ = b_w.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut b_r, &mut a_w);
    let _ = a_w.shutdown(Shutdown::Write);
    let _ = t.join();
}

pub fn copy_duplex_tcp(a: TcpStream, b: TcpStream) {
    let (Ok(mut a_r), Ok(mut b_r)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let (mut a_w, mut b_w) = (a, b);
    let t = thread::spawn(move || {
        let _ = io::copy(&mut a_r, &mut b_w);
        let _ = b_w.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut b_r, &mut a_w);
    let _ = a_w.shutdown(Shutdown::Write);
    let _ = t.join();
}

#[cfg(unix)]
pub fn copy_duplex_unix_tcp(u: UnixStream, t_stream: TcpStream) {
    let (Ok(mut u_r), Ok(mut t_r)) = (u.try_clone(), t_stream.try_clone()) else {
        return;
    };
    let (mut u_w, mut t_w) = (u, t_stream);
    let handle = thread::spawn(move || {
        let _ = io::copy(&mut u_r, &mut t_w);
        let _ = t_w.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut t_r, &mut u_w);
    let _ = u_w.shutdown(Shutdown::Write);
    let _ = handle.join();
}

#[cfg(all(test, unix))]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    // [spec:ars:req:sandbox.stdio/test]
    #[test]
    fn relay_child_stdio_streams_eof_output_and_exit() {
        let (mut host_side, guest_side) = UnixStream::pair().unwrap();
        let guest_out = guest_side.try_clone().unwrap();
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "input=$(cat); printf 'echo:%s' \"$input\"; printf 'warn' >&2; exit 7",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let pump = thread::spawn(move || relay_child_stdio(&mut child, guest_side, guest_out));

        write_frame(&mut host_side, &StdioFrame::Stdin(b"hello ".to_vec())).unwrap();
        write_frame(&mut host_side, &StdioFrame::Stdin(b"acp".to_vec())).unwrap();
        write_frame(&mut host_side, &StdioFrame::StdinEof).unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        while let Some(frame) = read_frame(&mut host_side).unwrap() {
            match frame {
                StdioFrame::Stdout(b) => stdout.extend(b),
                StdioFrame::Stderr(b) => stderr.extend(b),
                StdioFrame::Exit(c) => {
                    exit_code = Some(c);
                    break;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        let status = pump.join().unwrap().unwrap();
        assert_eq!(status.code(), Some(7));
        assert_eq!(exit_code, Some(7));
        assert_eq!(stdout, b"echo:hello acp");
        assert_eq!(stderr, b"warn");
    }

    // [spec:ars:req:sandbox.bridges/test]
    #[test]
    fn bridges_enforce_allowlist_and_revoke_on_drop() {
        let dir = std::env::temp_dir().join(format!("arsonist-bridge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mcp_port = mcp_listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = mcp_listener.accept() {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).is_ok() {
                    let _ = s.write_all(&buf);
                    let _ = s.flush();
                }
                let _ = s.read(&mut [0u8; 1]);
            }
        });

        let mut allowlist = IndexMap::new();
        allowlist.insert("doop-mcp".into(), HostEndpoint::Tcp { port: mcp_port });
        validate_host_endpoint("doop-mcp", &allowlist["doop-mcp"]).unwrap();

        let denied = resolve_bridges(
            &[BridgeSpec {
                name: "not-allowed".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
            }],
            &allowlist,
        );
        assert!(denied.is_err());

        let dup = resolve_bridges(
            &[
                BridgeSpec {
                    name: "doop-mcp".into(),
                    guest: GuestEndpoint::Tcp { port: 4400 },
                },
                BridgeSpec {
                    name: "doop-mcp".into(),
                    guest: GuestEndpoint::Tcp { port: 4400 },
                },
            ],
            &allowlist,
        );
        assert!(dup.is_err());

        let resolved = resolve_bridges(
            &[BridgeSpec {
                name: "doop-mcp".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
            }],
            &allowlist,
        )
        .unwrap();
        assert_eq!(resolved.len(), 1);

        let relay_sock = dir.join("v.sock_1024");
        let bridges = HostBridgeSet::bind_unix_relays(
            &[(relay_sock.clone(), resolved[0].host.clone())],
            None,
        )
        .unwrap();
        let mut client = UnixStream::connect(&relay_sock).unwrap();
        client.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");

        bridges.revoke();
        assert!(!relay_sock.exists());
        assert!(UnixStream::connect(&relay_sock).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
