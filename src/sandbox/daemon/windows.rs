//! Windows named-pipe transport for `arsonist serve` and `Client`, protected
//! by an explicit SDDL DACL restricting access to SYSTEM, Administrators, and
//! configured client SIDs.

#[cfg(not(unix))]
use std::io;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
};
#[cfg(not(unix))]
use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

#[cfg(not(unix))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use serde_json::json;

#[cfg(not(unix))]
use super::Client;
use super::{HealthStatus, RunEvent, SandboxBackend};
use crate::sandbox::{
    io::{StdioFrame, read_frame, write_frame},
    runtime::{RunIo, RunRequest, StdinInput},
    volumes::validate_name,
};
#[cfg(not(unix))]
use crate::sandbox::{runtime::ActiveRunInfo, volumes::VolumeInfo};

pub const DEFAULT_PIPE: &str = r"\\.\pipe\arsonist";
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

// [spec:ars:req:arrowslit.sandbox.daemon]
pub fn validate_pipe_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    let suffix = raw
        .strip_prefix(r"\\.\pipe\")
        .ok_or_else(|| anyhow::anyhow!("named pipe {raw:?} must start with \\\\.\\pipe\\"))?;
    ensure!(
        !suffix.is_empty() && !suffix.contains('\\') && !suffix.contains('/'),
        "named pipe {raw:?} must name one pipe under \\\\.\\pipe\\"
    );
    Ok(())
}

pub fn validate_sid(sid: &str) -> Result<()> {
    let valid_numeric = sid.starts_with("S-1-")
        && sid.len() > 4
        && sid[4..]
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    let valid_alias = sid.len() == 2 && sid.bytes().all(|b| b.is_ascii_uppercase());
    ensure!(
        valid_numeric || valid_alias,
        "invalid Windows SID or SDDL alias {sid:?}"
    );
    Ok(())
}

/// Build a protected DACL granting full control to SYSTEM and Administrators
/// plus read/write access to each explicitly configured client SID.
// [spec:ars:req:arrowslit.sandbox.daemon]
pub fn build_pipe_sddl(allowed_sids: &[String]) -> Result<String> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed_sids {
        validate_sid(sid)?;
        sddl.push_str(&format!("(A;;GRGW;;;{sid})"));
    }
    Ok(sddl)
}

/// Serve one HTTP/1.1 request over a duplex byte stream (used by Windows named
/// pipes and portable tests).
// [spec:ars:req:arrowslit.sandbox.daemon]
pub fn handle_stream_request<B: SandboxBackend, R: Read, W: Write>(
    reader: R,
    mut writer: W,
    backend: &B,
) -> Result<()> {
    let mut br = BufReader::new(reader);
    let mut req_line = String::new();
    if br.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http(
            &mut writer,
            400,
            "Bad Request",
            br#"{"error":"bad request"}"#,
        );
    }
    let method = parts[0];
    let target = parts[1];
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut content_len = 0usize;
    let mut header_bytes = req_line.len();
    loop {
        let mut line = String::new();
        let n = br.read_line(&mut line)?;
        ensure!(n > 0, "unexpected EOF reading headers");
        header_bytes += n;
        ensure!(header_bytes <= MAX_HEADER_BYTES, "HTTP headers too large");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().context("invalid Content-Length")?;
            ensure!(content_len <= MAX_BODY_BYTES, "request body too large");
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        br.read_exact(&mut body)?;
    }

    match (method, path) {
        ("GET", "/v1/health") => {
            let status = HealthStatus {
                ok: true,
                version: env!("CARGO_PKG_VERSION").into(),
                active_runs: backend.list_runs().len(),
            };
            write_http(
                &mut writer,
                200,
                "OK",
                &serde_json::to_string(&status)?.into_bytes(),
            )
        }
        ("GET", "/v1/runs") => {
            let runs = backend.list_runs();
            write_http(
                &mut writer,
                200,
                "OK",
                &serde_json::to_string(&runs)?.into_bytes(),
            )
        }
        ("GET", "/v1/volumes") => match backend.list_volumes() {
            Ok(vols) => write_http(
                &mut writer,
                200,
                "OK",
                &serde_json::to_string(&vols)?.into_bytes(),
            ),
            Err(err) => write_err(
                &mut writer,
                500,
                "Internal Server Error",
                &format!("{err:#}"),
            ),
        },
        ("DELETE", p) if p.starts_with("/v1/volumes/") => {
            let name = &p["/v1/volumes/".len()..];
            if let Err(err) = validate_name(name) {
                return write_err(&mut writer, 400, "Bad Request", &format!("{err:#}"));
            }
            match backend.delete_volume(name) {
                Ok(true) => write_http(&mut writer, 200, "OK", br#"{"deleted":true}"#),
                Ok(false) => write_err(&mut writer, 404, "Not Found", "volume not found"),
                Err(err) => write_err(&mut writer, 409, "Conflict", &format!("{err:#}")),
            }
        }
        ("POST", p) if p.starts_with("/v1/runs/") && p.ends_with("/cancel") => {
            let id = &p["/v1/runs/".len()..p.len() - "/cancel".len()];
            let force = query
                .split('&')
                .any(|kv| kv == "force=1" || kv == "force=true");
            if backend.cancel(id, force) {
                write_http(&mut writer, 200, "OK", br#"{"cancelled":true}"#)
            } else {
                write_err(&mut writer, 404, "Not Found", "run not active")
            }
        }
        ("POST", "/v1/runs") => {
            let request: RunRequest = match serde_json::from_slice(&body) {
                Ok(req) => req,
                Err(err) => return write_err(&mut writer, 400, "Bad Request", &format!("{err:#}")),
            };
            let framed = query.split('&').any(|kv| kv == "stream=framed");
            if framed {
                handle_framed_pipe(&mut br, &mut writer, backend, &request)
            } else {
                handle_ndjson_pipe(&mut writer, backend, &request)
            }
        }
        _ => write_err(&mut writer, 404, "Not Found", "unknown endpoint"),
    }
}

fn handle_ndjson_pipe<B: SandboxBackend, W: Write>(
    writer: &mut W,
    backend: &B,
    request: &RunRequest,
) -> Result<()> {
    let mut events: Vec<RunEvent> = Vec::new();
    let outcome = backend.run(request, RunIo::discard(), Box::new(|_| {}));
    write!(
        writer,
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n"
    )?;
    match outcome {
        Ok(out) => {
            events.push(RunEvent::Exited {
                code: out.exit_code,
                timed_out: out.timed_out,
                cancelled: out.cancelled,
            });
        }
        Err(err) => {
            events.push(RunEvent::Error {
                message: format!("{err:#}"),
            });
        }
    }
    for ev in events {
        writeln!(writer, "{}", serde_json::to_string(&ev)?)?;
    }
    writer.flush().map_err(Into::into)
}

fn handle_framed_pipe<B: SandboxBackend, R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    backend: &B,
    request: &RunRequest,
) -> Result<()> {
    let (tx, rx) = std::sync::mpsc::channel::<StdinInput>();
    while let Ok(Some(frame)) = read_frame(reader) {
        match frame {
            StdioFrame::Stdin(b) => {
                let _ = tx.send(StdinInput::Data(b));
            }
            StdioFrame::StdinEof => {
                let _ = tx.send(StdinInput::Eof);
                break;
            }
            _ => {}
        }
    }
    drop(tx);
    let stdout = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let stderr = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let run_id = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let out_c = stdout.clone();
    let err_c = stderr.clone();
    let id_c = run_id.clone();

    let outcome = backend.run(
        request,
        RunIo {
            stdin: Some(rx),
            on_stdout: Box::new(move |b| out_c.lock().unwrap().extend_from_slice(b)),
            on_stderr: Box::new(move |b| err_c.lock().unwrap().extend_from_slice(b)),
        },
        Box::new(move |id| *id_c.lock().unwrap() = id.to_owned()),
    )?;
    let id = run_id.lock().unwrap().clone();
    write!(
        writer,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: arsonist-stdio\r\nConnection: Upgrade\r\nX-Arsonist-Run-Id: {id}\r\n\r\n"
    )?;
    let out_bytes = stdout.lock().unwrap();
    if !out_bytes.is_empty() {
        write_frame(writer, &StdioFrame::Stdout(out_bytes.clone()))?;
    }
    let err_bytes = stderr.lock().unwrap();
    if !err_bytes.is_empty() {
        write_frame(writer, &StdioFrame::Stderr(err_bytes.clone()))?;
    }
    write_frame(writer, &StdioFrame::Exit(outcome.exit_code))
}

fn write_http<W: Write>(writer: &mut W, status: u16, reason: &str, body: &[u8]) -> Result<()> {
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()?;
    Ok(())
}

fn write_err<W: Write>(writer: &mut W, status: u16, reason: &str, message: &str) -> Result<()> {
    let body = json!({ "error": message }).to_string();
    write_http(writer, status, reason, body.as_bytes())
}

#[cfg(not(unix))]
fn parse_http_response<R: Read>(reader: R) -> Result<(u16, Option<String>, Vec<u8>)> {
    let mut br = BufReader::new(reader);
    let mut line = String::new();
    ensure!(br.read_line(&mut line)? > 0, "empty HTTP response");
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;
    let mut run_id = None;
    loop {
        let mut hdr = String::new();
        ensure!(br.read_line(&mut hdr)? > 0, "unexpected EOF in headers");
        let trimmed = hdr.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-arsonist-run-id")
        {
            run_id = Some(v.trim().to_owned());
        }
    }
    let mut body = Vec::new();
    br.read_to_end(&mut body)?;
    Ok((status, run_id, body))
}

#[cfg(windows)]
fn serve_pipe_loop<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    allowed_sids: &[String],
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;
    use std::sync::atomic::Ordering;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    validate_pipe_path(socket_path)?;
    let sddl = build_pipe_sddl(allowed_sids)?;
    let sddl_w: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
    let pipe_w: Vec<u16> = socket_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        bail!("SDDL conversion failed: {}", io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    while !shutdown.load(Ordering::Acquire) {
        // SAFETY: `pipe_w` is NUL-terminated UTF-16 and `sa` holds valid SDDL descriptor.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            unsafe { LocalFree(sd) };
            bail!(
                "CreateNamedPipeW({}) failed: {}",
                socket_path.display(),
                io::Error::last_os_error()
            );
        }
        let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) };
        if connected == 0
            && io::Error::last_os_error().raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32)
        {
            unsafe { CloseHandle(handle) };
            continue;
        }
        let backend = backend.clone();
        std::thread::spawn(move || {
            // SAFETY: `handle` is an exclusively owned connected named pipe handle.
            let file = unsafe { File::from_raw_handle(handle) };
            if let Ok(writer) = file.try_clone() {
                let _ = handle_stream_request(file, writer, &*backend);
            }
            unsafe {
                FlushFileBuffers(handle);
                DisconnectNamedPipe(handle);
            }
        });
    }
    backend.cancel_all(false);
    unsafe { LocalFree(sd) };
    Ok(())
}

// [spec:ars:req:arrowslit.sandbox.daemon]
#[cfg(not(unix))]
pub fn serve_until<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    allowed_sids: Vec<String>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    #[cfg(windows)]
    {
        serve_pipe_loop(socket_path, backend, &allowed_sids, shutdown)
    }
    #[cfg(not(windows))]
    {
        let _ = (socket_path, backend, allowed_sids, shutdown);
        bail!("Windows named-pipe daemon requires Windows")
    }
}

#[cfg(not(unix))]
impl Client {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    fn send_json(&self, method: &str, target: &str, body: Option<&[u8]>) -> Result<(u16, String)> {
        validate_pipe_path(&self.socket)?;
        let mut pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.socket)
            .with_context(|| format!("connecting to named pipe {}", self.socket.display()))?;
        let payload = body.unwrap_or(&[]);
        write!(
            pipe,
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )?;
        if !payload.is_empty() {
            pipe.write_all(payload)?;
        }
        pipe.flush()?;
        let (status, _id, resp) = parse_http_response(pipe)?;
        Ok((status, String::from_utf8_lossy(&resp).into_owned()))
    }

    pub fn health(&self) -> Result<HealthStatus> {
        let (status, body) = self.send_json("GET", "/v1/health", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing health response")
    }

    pub fn list_runs(&self) -> Result<Vec<ActiveRunInfo>> {
        let (status, body) = self.send_json("GET", "/v1/runs", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing runs response")
    }

    pub fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        let (status, body) = self.send_json("GET", "/v1/volumes", None)?;
        ensure!(
            status == 200,
            "daemon returned HTTP {status}: {}",
            body.trim()
        );
        serde_json::from_str(&body).context("parsing volumes response")
    }

    pub fn delete_volume(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        let (status, body) = self.send_json("DELETE", &format!("/v1/volumes/{name}"), None)?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => bail!("daemon returned HTTP {status}: {}", body.trim()),
        }
    }

    pub fn cancel_run(&self, id: &str, force: bool) -> Result<bool> {
        let q = if force { "?force=1" } else { "" };
        let (status, body) = self.send_json("POST", &format!("/v1/runs/{id}/cancel{q}"), None)?;
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => bail!("daemon returned HTTP {status}: {}", body.trim()),
        }
    }

    pub fn run_framed_with_id(
        &self,
        request: &RunRequest,
        mut io: RunIo,
        on_started: impl FnOnce(&str),
    ) -> Result<(String, i32)> {
        validate_pipe_path(&self.socket)?;
        let mut pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.socket)
            .with_context(|| format!("connecting to named pipe {}", self.socket.display()))?;
        let payload = serde_json::to_vec(request)?;
        write!(
            pipe,
            "POST /v1/runs?stream=framed HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nUpgrade: arsonist-stdio\r\nConnection: Upgrade\r\n\r\n",
            payload.len()
        )?;
        pipe.write_all(&payload)?;
        if let Some(rx) = io.stdin.take() {
            while let Ok(item) = rx.recv() {
                match item {
                    StdinInput::Data(b) => write_frame(&mut pipe, &StdioFrame::Stdin(b))?,
                    StdinInput::Eof => {
                        write_frame(&mut pipe, &StdioFrame::StdinEof)?;
                        break;
                    }
                }
            }
        } else {
            write_frame(&mut pipe, &StdioFrame::StdinEof)?;
        }
        pipe.flush()?;

        let mut br = BufReader::new(pipe);
        let mut line = String::new();
        ensure!(br.read_line(&mut line)? > 0, "empty framed response");
        ensure!(line.contains(" 101 "), "expected 101 upgrade, got {line:?}");
        let mut run_id = String::new();
        loop {
            let mut hdr = String::new();
            ensure!(br.read_line(&mut hdr)? > 0, "EOF in upgrade headers");
            let t = hdr.trim_end_matches(['\r', '\n']);
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':')
                && k.trim().eq_ignore_ascii_case("x-arsonist-run-id")
            {
                run_id = v.trim().to_owned();
            }
        }
        on_started(&run_id);
        let mut exit_code = None;
        while let Some(frame) = read_frame(&mut br)? {
            match frame {
                StdioFrame::Stdout(b) => (io.on_stdout)(&b),
                StdioFrame::Stderr(b) => (io.on_stderr)(&b),
                StdioFrame::Exit(code) => {
                    exit_code = Some(code);
                    break;
                }
                _ => {}
            }
        }
        Ok((run_id, exit_code.context("daemon closed pipe before exit")?))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::sandbox::{
        network::NetworkMode,
        runtime::{ActiveRunInfo, RunOutcome},
        volumes::VolumeInfo,
    };

    struct StubBackend;

    impl SandboxBackend for StubBackend {
        fn run(
            &self,
            _request: &RunRequest,
            mut io: RunIo,
            on_started: Box<dyn FnOnce(&str) + Send>,
        ) -> Result<RunOutcome> {
            on_started("run-win-1");
            if let Some(rx) = io.stdin.take()
                && let Ok(StdinInput::Data(b)) = rx.recv()
            {
                (io.on_stdout)(&b);
            }
            Ok(RunOutcome {
                exit_code: 7,
                timed_out: false,
                cancelled: false,
            })
        }
        fn cancel(&self, id: &str, _force: bool) -> bool {
            id == "run-win-1"
        }
        fn cancel_all(&self, _force: bool) {}
        fn list_runs(&self) -> Vec<ActiveRunInfo> {
            vec![ActiveRunInfo {
                id: "run-win-1".into(),
                image: "mcr.microsoft.com/windows/servercore:ltsc2025".into(),
                slot: "sandbox-1".into(),
                started_at_unix: 1,
            }]
        }
        fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
            Ok(vec![])
        }
        fn delete_volume(&self, _name: &str) -> Result<bool> {
            Ok(false)
        }
    }

    // [spec:ars:req:arrowslit.sandbox.daemon/test]
    #[test]
    fn named_pipe_paths_validate_prefix_and_single_segment() {
        assert!(validate_pipe_path(Path::new(DEFAULT_PIPE)).is_ok());
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\arsonist-dev")).is_ok());
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\")).is_err());
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\nested\name")).is_err());
        assert!(validate_pipe_path(Path::new("/run/arsonist/daemon.sock")).is_err());
    }

    // [spec:ars:req:arrowslit.sandbox.daemon/test]
    #[test]
    fn pipe_sddl_restricts_access_and_rejects_malformed_sids() {
        assert_eq!(build_pipe_sddl(&[]).unwrap(), "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        let custom = build_pipe_sddl(&["S-1-5-21-100-200-300-1001".into(), "NS".into()]).unwrap();
        assert_eq!(
            custom,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)(A;;GRGW;;;NS)"
        );
        for bad in ["", "S-1-", "S-1-5-abc", "BA)(A;;GA;;;WD", "Everyone", "wd"] {
            assert!(validate_sid(bad).is_err(), "expected {bad:?} to fail");
            assert!(build_pipe_sddl(&[bad.into()]).is_err());
        }
    }

    // [spec:ars:req:arrowslit.sandbox.daemon/test]
    #[test]
    fn pipe_http_handler_serves_health_and_framed_runs() {
        let mut resp = Vec::new();
        handle_stream_request(
            Cursor::new(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            &mut resp,
            &StubBackend,
        )
        .unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("\"active_runs\":1"));

        let req = RunRequest {
            image: "img".into(),
            command: Some(vec!["cmd.exe".into()]),
            env: Default::default(),
            files: vec![],
            volumes: vec![],
            bridges: vec![],
            network: NetworkMode::None,
            stdio: true,
            vcpus: None,
            memory_mib: None,
            timeout_secs: None,
        };
        let body = serde_json::to_vec(&req).unwrap();
        let mut framed_req = format!(
            "POST /v1/runs?stream=framed HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        framed_req.extend_from_slice(&body);
        write_frame(&mut framed_req, &StdioFrame::Stdin(b"ping".to_vec())).unwrap();
        write_frame(&mut framed_req, &StdioFrame::StdinEof).unwrap();

        let mut framed_resp = Vec::new();
        handle_stream_request(Cursor::new(framed_req), &mut framed_resp, &StubBackend).unwrap();
        let split = framed_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
            + 4;
        let head = std::str::from_utf8(&framed_resp[..split]).unwrap();
        assert!(head.contains("101 Switching Protocols"));
        assert!(head.contains("X-Arsonist-Run-Id: run-win-1"));
        let mut cursor = &framed_resp[split..];
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some(StdioFrame::Stdout(b"ping".to_vec()))
        );
        assert_eq!(read_frame(&mut cursor).unwrap(), Some(StdioFrame::Exit(7)));
    }
}
