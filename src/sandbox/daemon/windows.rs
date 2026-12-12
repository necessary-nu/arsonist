//! Windows named-pipe transport for `arsonist serve`, protected by an
//! explicit SDDL DACL restricting access to SYSTEM, Administrators, and
//! configured client SIDs. Its client is `arsonist_client::Client`.

// The server half only serves on Windows, but builds everywhere so its tests
// run on every host.
#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(not(unix))]
use std::path::Path;
#[cfg(not(unix))]
use std::sync::{Arc, atomic::AtomicBool};
#[cfg(windows)]
use std::{thread, time::Duration};

#[cfg(windows)]
use anyhow::Context;
#[cfg(not(any(unix, windows)))]
use anyhow::bail;
use anyhow::{Result, ensure};

#[cfg(not(unix))]
use super::{Limits, SandboxBackend};
#[cfg(windows)]
use super::{
    admission::Admission,
    routes::{handle_request, write_error},
};
#[cfg(not(unix))]
use crate::sandbox::trust::Access;
pub use arsonist_client::transport::validate_pipe_path;

pub const DEFAULT_PIPE: &str = r"\\.\pipe\arsonist";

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
/// plus read/write access to each explicitly configured client SID. That is
/// 0x12019b, FILE_GENERIC_READ and FILE_GENERIC_WRITE without
/// FILE_CREATE_PIPE_INSTANCE, which would let a client serve the pipe too.
// [spec:ars:req:arrowslit.sandbox.daemon]
// [spec:ars:req:sandbox.daemon.pipe-identity]
pub fn build_pipe_sddl(allowed_sids: &[String]) -> Result<String> {
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in allowed_sids {
        validate_sid(sid)?;
        sddl.push_str(&format!("(A;;0x12019b;;;{sid})"));
    }
    Ok(sddl)
}

/// Serve until `shutdown`, then drain the runs and return once every
/// connection's thread has ended, so that a service stop never ends the
/// process under a run.
// [spec:ars:req:sandbox.daemon.admission]
// [spec:ars:req:sandbox.daemon.trust-domain]
// [spec:ars:req:sandbox.daemon.pipe-identity]
// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
fn serve_pipe_loop<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    use std::sync::atomic::Ordering;

    validate_pipe_path(socket_path)?;
    let sddl = build_pipe_sddl(&access.allowed_sids)?;
    let admission = Admission::new(limits);
    let mut listener = arsonist_client::pipe::PipeListener::bind(socket_path, &sddl)?;
    crate::info!("sandbox daemon listening at {}", socket_path.display());

    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    while !shutdown.load(Ordering::Acquire) {
        // Short waits, so that a shutdown needs no client to be noticed.
        let Some(conn) = listener.accept(Some(Duration::from_millis(200)))? else {
            continue;
        };
        workers.retain(|worker| !worker.is_finished());
        let pipe = conn.into_pipe();
        let Some(admitted) = admission.requests.try_acquire() else {
            refuse(pipe);
            continue;
        };
        let backend = backend.clone();
        let admission = admission.clone();
        let access = access.clone();
        let spawned = thread::Builder::new()
            .name("arsonist-daemon".into())
            .spawn(move || {
                let mut admitted = admitted;
                let writer = pipe.clone();
                let identify = || {
                    access.admit_pipe_client(|| {
                        let client = pipe
                            .client_identity()
                            .context("identifying the pipe client")?;
                        Ok((client.sid, client.system))
                    })
                };
                let _ = handle_request(
                    pipe.clone(),
                    writer,
                    &*backend,
                    &admission,
                    &mut admitted,
                    identify,
                );
                pipe.cancel_io();
                // Held until the thread ends, so the gates count threads.
                // Closing leaves the answer for the peer without waiting for
                // it to be read.
                drop((pipe, admitted));
            });
        match spawned {
            Ok(worker) => workers.push(worker),
            Err(err) => crate::warn!("daemon could not start a connection handler: {err}"),
        }
    }
    drop(listener);
    backend.cancel_all(false);
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

/// Turn a connection away on the accepting thread. The answer fits the new
/// instance's empty buffer, so writing it does not wait for the client (the
/// timeout makes sure), and closing leaves it there for the client to read.
// [spec:ars:req:sandbox.daemon.admission]
#[cfg(windows)]
fn refuse(mut pipe: arsonist_client::pipe::OverlappedPipe) {
    pipe.set_write_timeout(Some(Duration::from_millis(100)));
    let _ = write_error(
        &mut pipe,
        503,
        "Service Unavailable",
        "the daemon is handling as many requests as it admits",
    );
}

// [spec:ars:req:arrowslit.sandbox.daemon]
#[cfg(not(unix))]
pub fn serve_until<B: SandboxBackend>(
    socket_path: &Path,
    backend: Arc<B>,
    access: Access,
    limits: Limits,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    #[cfg(windows)]
    {
        serve_pipe_loop(socket_path, backend, access, limits, shutdown)
    }
    #[cfg(not(windows))]
    {
        let _ = (socket_path, backend, access, limits, shutdown);
        bail!("Windows named-pipe daemon requires Windows")
    }
}

#[cfg(test)]
mod tests;
