//! Windows guest bootstrap (`arsonist windows-guest`) for `windows-hyperv`
//! VMs, plus SSH agent named-pipe relay and Job-Object workload lifecycle.

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use anyhow::{Context, Result, bail, ensure};

#[cfg(any(windows, test))]
use crate::windows::protocol::VM_INFO_PATH;
use crate::{
    protocol::VmInfo,
    sandbox::io::status_code,
    windows::protocol::{Job, SSH_AGENT_PIPE, ToGuest, ToHost},
};

/// Resolve the final environment map for a guest workload: ordered entries
/// with later entries overriding earlier ones, plus `ARSONIST_VM_INFO` and
/// `SSH_AUTH_SOCK` (when SSH signing is enabled).
// [spec:ars:req:arrowslit.guest.job]
// [spec:ars:req:arrowslit.isolation.signing]
pub fn resolve_guest_env(job: &Job, vm_info_path: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in &job.env {
        env.insert(k.clone(), v.clone());
    }
    if job.info.is_some() {
        env.insert(
            "ARSONIST_VM_INFO".into(),
            vm_info_path.to_string_lossy().into_owned(),
        );
    }
    if job.ssh_agent {
        env.insert("SSH_AUTH_SOCK".into(), SSH_AGENT_PIPE.into());
    }
    env
}

/// Persist `VmInfo` to `dest` (`vm.json`) inside the guest.
// [spec:ars:req:arrowslit.guest.job]
pub fn write_vm_info(info: &VmInfo, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(info)?;
    fs::write(dest, bytes).with_context(|| format!("writing {}", dest.display()))
}

/// Extract a bounded tar payload sent over the control channel into guest paths.
pub fn unpack_job_files<R: Read>(reader: R, tar_bytes: u64, root: &Path) -> Result<()> {
    if tar_bytes == 0 {
        return Ok(());
    }
    let mut archive = tar::Archive::new(reader.take(tar_bytes));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        let target = map_guest_target(root, &rel)?;
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = fs::File::create(&target)?;
            std::io::copy(&mut entry, &mut out)?;
        }
    }
    Ok(())
}

fn map_guest_target(root: &Path, entry_path: &Path) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for comp in entry_path.components() {
        match comp {
            std::path::Component::Normal(p) => out.push(p),
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            std::path::Component::Prefix(_) => {}
            std::path::Component::ParentDir => {
                bail!("job file path {:?} escapes guest root", entry_path)
            }
        }
    }
    Ok(out)
}

/// Read one JSON control message (`ToGuest`) line from `reader`.
pub fn read_control_message<R: BufRead>(reader: &mut R) -> Result<Option<ToGuest>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let msg: ToGuest = serde_json::from_str(line.trim()).context("parsing ToGuest message")?;
    Ok(Some(msg))
}

/// Write one JSON control message (`ToHost`) line to `writer`.
pub fn write_control_message<W: Write>(writer: &mut W, msg: &ToHost) -> Result<()> {
    let line = serde_json::to_string(msg)?;
    writeln!(writer, "{line}")?;
    writer.flush().context("flushing ToHost message")
}

/// Spawn the workload configured by `job`, write `ToHost::Started`, wait for
/// exit (draining if `ToGuest::Drain` arrives), and write `ToHost::Exited`.
// [spec:ars:req:arrowslit.guest.job]
// [spec:ars:req:arrowslit.guest.protocol]
pub fn run_control_session<R: Read, W: Write>(
    reader: R,
    mut writer: W,
    file_root: &Path,
    vm_info_path: &Path,
) -> Result<SessionOutcome> {
    let mut buf = BufReader::new(reader);
    let Some(msg) = read_control_message(&mut buf)? else {
        return Ok(SessionOutcome::Disconnected);
    };
    match msg {
        ToGuest::Snapshot => Ok(SessionOutcome::Snapshot),
        ToGuest::Drain => Ok(SessionOutcome::DrainedBeforeJob),
        ToGuest::Job(job) => {
            ensure!(!job.command.is_empty(), "job command must be nonempty");
            unpack_job_files(&mut buf, job.files, file_root)?;
            if let Some(info) = &job.info {
                write_vm_info(info, vm_info_path)?;
            }
            let env = resolve_guest_env(&job, vm_info_path);
            let mut cmd = Command::new(&job.command[0]);
            cmd.args(&job.command[1..])
                .env_clear()
                .envs(&env)
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            if let Some(wd) = &job.working_dir {
                cmd.current_dir(wd);
            }
            let mut child = spawn_confined(cmd)?;
            write_control_message(&mut writer, &ToHost::Started)?;
            let status = child.wait().context("waiting for guest workload")?;
            let code = status_code(status);
            write_control_message(
                &mut writer,
                &ToHost::Exited {
                    success: status.success(),
                    code: Some(code),
                },
            )?;
            Ok(SessionOutcome::Completed { exit_code: code })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    Snapshot,
    DrainedBeforeJob,
    Disconnected,
    Completed { exit_code: i32 },
}

fn spawn_confined(mut cmd: Command) -> Result<Child> {
    let child = cmd.spawn().context("spawning guest workload")?;
    #[cfg(windows)]
    attach_kill_on_close_job(&child)?;
    Ok(child)
}

#[cfg(windows)]
fn attach_kill_on_close_job(child: &Child) -> Result<()> {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    // SAFETY: creates an anonymous Job Object with KILL_ON_JOB_CLOSE and assigns `child`.
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            bail!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            bail!(
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let assigned = AssignProcessToJobObject(job, child.as_raw_handle());
        if assigned == 0 {
            CloseHandle(job);
            bail!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // Keep the Job handle open for the process lifetime by letting Windows
        // close it on guest process exit (or explicit termination).
        std::mem::forget(job);
    }
    Ok(())
}

/// Guest entrypoint for `arsonist windows-guest` inside `windows-hyperv` VMs.
// [spec:ars:req:arrowslit.guest.protocol]
// [spec:ars:req:arrowslit.isolation.signing]
#[cfg(windows)]
pub fn run() -> Result<()> {
    use crate::windows::hv_socket::{HV_GUID_WILDCARD, HvAddr, HvListener};
    use crate::windows::protocol::CONTROL_PORT;

    let listener = HvListener::bind(&HvAddr::new(HV_GUID_WILDCARD, CONTROL_PORT)?)?;
    loop {
        let mut stream = listener.accept()?;
        let mut read_half = HvStreamBorrow(&mut stream);
        let mut out_buf = Vec::new();
        let outcome = run_control_session(
            &mut read_half,
            &mut out_buf,
            Path::new(r"C:\"),
            Path::new(VM_INFO_PATH),
        )?;
        if !out_buf.is_empty() {
            let _ = stream.write_all(&out_buf);
            let _ = stream.flush();
        }
        if outcome != SessionOutcome::Snapshot {
            return Ok(());
        }
    }
}

#[cfg(windows)]
struct HvStreamBorrow<'a>(&'a mut crate::windows::hv_socket::HvStream);

#[cfg(windows)]
impl Read for HvStreamBorrow<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    // [spec:ars:req:arrowslit.guest.job/test]
    // [spec:ars:req:arrowslit.isolation.signing/test]
    #[test]
    fn guest_env_sets_vm_info_and_ssh_pipe() {
        let job = Job {
            env: vec![("K".into(), "first".into()), ("K".into(), "second".into())],
            command: vec!["echo".into()],
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: true,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: Some(VmInfo {
                slot: "win-1".into(),
                host: "h".into(),
                image: "img@sha256:0".into(),
                kernel: "hyperv".into(),
                arsonist: "0.1.0".into(),
            }),
            entropy_seed: None,
        };
        let env = resolve_guest_env(&job, Path::new(VM_INFO_PATH));
        assert_eq!(env.get("K").map(String::as_str), Some("second"));
        assert_eq!(
            env.get("ARSONIST_VM_INFO").map(String::as_str),
            Some(VM_INFO_PATH)
        );
        assert_eq!(
            env.get("SSH_AUTH_SOCK").map(String::as_str),
            Some(SSH_AGENT_PIPE)
        );
    }

    // [spec:ars:req:arrowslit.guest.protocol/test]
    #[test]
    fn control_session_handles_snapshot_and_job_exit() {
        let snap_wire = format!("{}\n", serde_json::to_string(&ToGuest::Snapshot).unwrap());
        let mut out = Vec::new();
        let outcome = run_control_session(
            Cursor::new(snap_wire.as_bytes()),
            &mut out,
            &std::env::temp_dir(),
            &std::env::temp_dir().join("arsonist-unused-vm.json"),
        )
        .unwrap();
        assert_eq!(outcome, SessionOutcome::Snapshot);
        assert!(out.is_empty());

        let dir = std::env::temp_dir().join(format!("arsonist-wguest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vm_json = dir.join("vm.json");

        #[cfg(unix)]
        let command = vec!["/bin/sh".into(), "-c".into(), "exit 0".into()];
        #[cfg(windows)]
        let command = vec!["cmd.exe".into(), "/C".into(), "exit 0".into()];

        let job = Job {
            env: vec![],
            command,
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: false,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: Some(VmInfo {
                slot: "win-1".into(),
                host: "h".into(),
                image: "img@sha256:0".into(),
                kernel: "hyperv".into(),
                arsonist: "0.1.0".into(),
            }),
            entropy_seed: None,
        };
        let wire = format!(
            "{}\n",
            serde_json::to_string(&ToGuest::Job(Box::new(job))).unwrap()
        );
        let mut responses = Vec::new();
        let outcome =
            run_control_session(Cursor::new(wire.as_bytes()), &mut responses, &dir, &vm_json)
                .unwrap();
        assert_eq!(outcome, SessionOutcome::Completed { exit_code: 0 });
        assert!(vm_json.is_file());
        let lines: Vec<ToHost> = String::from_utf8(responses)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines,
            vec![
                ToHost::Started,
                ToHost::Exited {
                    success: true,
                    code: Some(0),
                },
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
