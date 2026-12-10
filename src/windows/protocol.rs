//! Host-guest wire protocol for Arrowslit Windows VMs (`AF_HYPERV`) and
//! `HcsCreateProcess` parameter construction for `windows-container`.

use std::collections::BTreeMap;

#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    protocol::VmInfo,
    sandbox::{io::GuestEndpoint, volumes::GuestVolume},
};

/// `AF_HYPERV` vsock-template ports shared by host and `windows-guest`.
pub const CONTROL_PORT: u32 = 1021;
pub const SSH_AGENT_PORT: u32 = 1022;
pub const STDIO_PORT: u32 = 1023;
pub const BRIDGE_PORT_BASE: u32 = 1024;

/// Named pipe where Windows OpenSSH looks for an SSH signing agent.
pub const SSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
pub const VM_INFO_PATH: &str = r"C:\ProgramData\arsonist\vm.json";
pub const CACHE_LABEL: &str = "arsonist-cache";
const ENTROPY_SEED_BYTES: usize = 64;

/// Generate 64 bytes of fresh host entropy (base64) for reseeding restored VMs.
pub fn fresh_entropy_seed() -> Result<String> {
    let mut bytes = [0u8; ENTROPY_SEED_BYTES];
    #[cfg(unix)]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .context("opening /dev/urandom")?
            .read_exact(&mut bytes)
            .context("reading host entropy seed")?;
    }
    #[cfg(windows)]
    {
        // RtlGenRandom (SystemFunction036 in advapi32.dll) fills `bytes` with CSPRNG output.
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn SystemFunction036(random_buffer: *mut u8, random_buffer_len: u32) -> u8;
        }
        // SAFETY: `bytes` is a valid writable buffer of `ENTROPY_SEED_BYTES` bytes.
        let ok = unsafe { SystemFunction036(bytes.as_mut_ptr(), bytes.len() as u32) };
        anyhow::ensure!(ok != 0, "SystemFunction036 failed to generate entropy");
    }
    Ok(STANDARD.encode(bytes))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToGuest {
    Job(Box<Job>),
    Drain,
    /// Host probe before `HcsSaveComputeSystem`: flush disks, close this
    /// connection, and loop back to accept the real job after restore.
    Snapshot,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToHost {
    SshAgent,
    Bridge {
        index: usize,
    },
    Started,
    Exited {
        success: bool,
        #[serde(default)]
        code: Option<i32>,
    },
}

// [spec:ars:req:arrowslit.guest.job]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    /// Ordered environment pairs; later entries override earlier ones.
    pub env: Vec<(String, String)>,
    /// Workload argv.
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<Cache>,
    /// Length in bytes of the tar stream following the job JSON line.
    #[serde(default)]
    pub files: u64,
    #[serde(default)]
    pub ssh_agent: bool,
    #[serde(default)]
    pub stdio: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<GuestEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<GuestVolume>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info: Option<VmInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_seed: Option<String>,
    /// Optional host UTC epoch seconds for resynchronizing the guest clock after
    /// restoring a warm snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utc_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cache {
    pub paths: Vec<String>,
    pub reset_usage: f64,
}

/// Format an argv slice into a Windows `CreateProcessW` / `HcsCreateProcess`
/// command line following MSVC quoting rules.
pub fn format_windows_command_line(argv: &[String]) -> Result<String> {
    anyhow::ensure!(!argv.is_empty(), "command argv must be nonempty");
    let mut out = String::new();
    for (idx, arg) in argv.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
        if !needs_quotes {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    Ok(out)
}

/// Build the `HcsCreateProcess` JSON parameters for `windows-container`.
// [spec:ars:req:arrowslit.guest.protocol]
// [spec:ars:req:arrowslit.guest.job]
pub fn build_hcs_process_params(job: &Job) -> Result<Value> {
    let command_line = format_windows_command_line(&job.command)?;
    let mut env_map = BTreeMap::new();
    for (k, v) in &job.env {
        env_map.insert(k.clone(), v.clone());
    }
    if job.info.is_some() {
        env_map
            .entry("ARSONIST_VM_INFO".into())
            .or_insert_with(|| VM_INFO_PATH.into());
    }
    Ok(json!({
        "CommandLine": command_line,
        "WorkingDirectory": job.working_dir.as_deref().unwrap_or(r"C:\"),
        "Environment": env_map,
        "EmulateConsole": false,
        "CreateStdInPipe": job.stdio,
        "CreateStdOutPipe": true,
        "CreateStdErrPipe": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.guest.protocol/test]
    // [spec:ars:req:arrowslit.guest.job/test]
    #[test]
    fn protocol_and_hcs_process_params_round_trip() {
        let job = Job {
            env: vec![
                ("FOO".into(), "1".into()),
                ("FOO".into(), "2".into()),
                ("BAR".into(), "ok".into()),
            ],
            command: vec![
                r"C:\Program Files\App\run.exe".into(),
                "--msg".into(),
                r#"hello "world"\"#.into(),
            ],
            working_dir: Some(r"C:\work".into()),
            cache: Some(Cache {
                paths: vec![r"C:\cache\cargo".into()],
                reset_usage: 0.9,
            }),
            files: 0,
            ssh_agent: true,
            stdio: true,
            bridges: vec![GuestEndpoint::Tcp { port: 4400 }],
            volumes: vec![GuestVolume {
                label: "av-0000000000001".into(),
                guest_path: r"C:\tenant".into(),
                root: None,
            }],
            info: Some(VmInfo {
                slot: "win-1".into(),
                host: "winhost".into(),
                image: "img@sha256:abc".into(),
                kernel: "hyperv".into(),
                arsonist: "0.1.0".into(),
            }),
            entropy_seed: Some(fresh_entropy_seed().unwrap()),
            utc_unix_secs: Some(1_796_759_100),
        };

        let wire = serde_json::to_string(&ToGuest::Job(Box::new(job.clone()))).unwrap();
        let decoded: ToGuest = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, ToGuest::Job(Box::new(job.clone())));

        let params = build_hcs_process_params(&job).unwrap();
        assert_eq!(params["WorkingDirectory"], r"C:\work");
        assert_eq!(params["Environment"]["FOO"], "2");
        assert_eq!(params["Environment"]["ARSONIST_VM_INFO"], VM_INFO_PATH);
        assert_eq!(params["CreateStdInPipe"], true);
        assert_eq!(
            params["CommandLine"],
            r#""C:\Program Files\App\run.exe" --msg "hello \"world\"\\""#
        );
    }

    #[test]
    fn fresh_entropy_seeds_are_distinct() {
        let a = fresh_entropy_seed().unwrap();
        let b = fresh_entropy_seed().unwrap();
        assert_ne!(a, b);
        assert_eq!(STANDARD.decode(&a).unwrap().len(), ENTROPY_SEED_BYTES);
    }
}
