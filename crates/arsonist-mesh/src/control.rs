//! The mesh's control socket, `state_dir/mesh/control.sock`, on which
//! `arsonist mesh check` asks the running mesh to probe its peers. Only
//! root reaches it: it lies in the mesh's directory, which only root may
//! enter, and the mesh answers only its own user. One request per
//! connection, a line of JSON, answered with a line of JSON.

use std::fs::{self, DirBuilder, Permissions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arsonist_base::warn;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::check::{self, Report};
use super::peers::Peers;

const MAX_REQUEST: u64 = 64 << 10;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `mesh check` waits for the mesh's answer: longer than the
/// probes, which run at once, take.
const ASK_TIMEOUT: Duration = Duration::from_secs(60);

pub fn socket_file(state_dir: &Path) -> PathBuf {
    state_dir.join("mesh").join("control.sock")
}

/// Probe the pairs of this host and each of `hosts` for `network`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub check: String,
    pub hosts: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Report(Report),
    Error(String),
}

/// Binds the socket at `path`, replacing one a previous run left, in a
/// directory only root may enter.
// [spec:ars:req:mesh.check]
pub fn bind(path: &Path) -> Result<UnixListener> {
    let dir = path.parent().context("the socket has a directory")?;
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("removing {}", path.display()));
        }
        _ => {}
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Answers requests on `listener` until the mesh stops.
pub async fn serve(listener: UnixListener, peers: Arc<Peers>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(answer(stream, peers.clone()));
            }
            Err(e) => {
                warn!("mesh: the control socket: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

// [spec:ars:req:mesh.check]
async fn answer(stream: UnixStream, peers: Arc<Peers>) {
    // SAFETY: geteuid cannot fail.
    let own = unsafe { libc::geteuid() };
    if stream.peer_cred().ok().map(|c| c.uid()) != Some(own) {
        return warn!("mesh: refused a control connection from another user");
    }
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = tokio::io::BufReader::new(read.take(MAX_REQUEST));
    let read = tokio::time::timeout(READ_TIMEOUT, reader.read_line(&mut line)).await;
    let answer = match read.map(|r| r.map(|_| serde_json::from_str::<Request>(&line))) {
        Ok(Ok(Ok(request))) => {
            Answer::Report(check::run(peers, request.check, request.hosts).await)
        }
        Ok(Ok(Err(e))) => Answer::Error(format!("a request the mesh does not take: {e}")),
        Ok(Err(e)) => Answer::Error(format!("reading the request: {e}")),
        Err(_) => Answer::Error("no request in time".into()),
    };
    let mut text = serde_json::to_string(&answer).expect("an answer serializes");
    text.push('\n');
    let _ = write.write_all(text.as_bytes()).await;
}

/// Asks the mesh whose socket is at `path` to probe as `request` says.
// [spec:ars:req:mesh.check]
pub fn ask(path: &Path, request: &Request) -> Result<Report> {
    let mut stream = match std::os::unix::net::UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => bail!(
            "the mesh is not running ({} does not answer): `mesh check` asks the running mesh \
             to probe its peers, so start arsonist-mesh.service",
            path.display()
        ),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => bail!(
            "{}: permission denied; only root may ask the mesh to probe",
            path.display()
        ),
        Err(e) => return Err(e).with_context(|| format!("connecting to {}", path.display())),
    };
    stream.set_read_timeout(Some(ASK_TIMEOUT))?;
    writeln!(stream, "{}", serde_json::to_string(request)?)?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .context("waiting for the mesh's answer")?;
    match serde_json::from_str::<Answer>(&line).context("the mesh's answer")? {
        Answer::Report(report) => Ok(report),
        Answer::Error(e) => bail!("the mesh: {e}"),
    }
}

#[cfg(test)]
mod tests;
