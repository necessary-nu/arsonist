//! A run request checked against the sandbox configuration, as a backend
//! boots it.

use std::{collections::HashSet, fmt, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use arsonist_client::{InlineFile, Labels, RunRequest, validate_labels};

use crate::{
    backend::Backend,
    config::{Config, IoEngine, check_guest_path, validate_vm_memory_mib, validate_vm_vcpus},
    images::Version,
    registry::Platform,
    sandbox::{
        images::check_admitted,
        io::{ResolvedBridge, resolve_bridges},
        network::ResolvedNetwork,
        volumes::{VolumeMount, validate_name},
    },
};

/// The smallest scratch disk a run may ask for, which ext4 still fits.
pub const MIN_SCRATCH_MIB: u64 = 64;

/// An inline file's bytes. Its `Debug` leaves them out.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedFile {
    pub guest_path: String,
    pub data: Vec<u8>,
    pub mode: u32,
}

/// An inline file's bytes, once its guest path is one the backend can
/// write.
// [spec:ars:req:sandbox.run]
pub trait DecodeInlineFile {
    fn decode(&self) -> Result<DecodedFile> {
        self.decode_for(Platform::LinuxAmd64)
    }

    fn decode_for(&self, platform: Platform) -> Result<DecodedFile>;
}

impl DecodeInlineFile for InlineFile {
    fn decode_for(&self, platform: Platform) -> Result<DecodedFile> {
        check_guest_path(platform, &self.guest_path, "files.guest_path")?;
        Ok(DecodedFile {
            guest_path: self.guest_path.clone(),
            data: self.data()?,
            mode: self.mode & 0o7777,
        })
    }
}

// [spec:ars:req:sandbox.run.secrets-at-rest+1]
impl fmt::Debug for DecodedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedFile")
            .field("guest_path", &self.guest_path)
            .field("bytes", &self.data.len())
            .field("mode", &format_args!("{:o}", self.mode))
            .finish()
    }
}

/// A run request the sandbox configuration admits. Its `Debug` leaves out
/// the environment's values and the files' contents.
#[derive(Clone)]
pub struct ValidatedRun {
    pub image: String,
    pub platform: Platform,
    pub command: Option<Vec<String>>,
    pub env: Vec<(String, String)>,
    pub files: Vec<DecodedFile>,
    pub volumes: Vec<VolumeMount>,
    pub bridges: Vec<ResolvedBridge>,
    pub network: ResolvedNetwork,
    pub stdio: bool,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub timeout: Duration,
    pub scratch_bytes: u64,
    pub io_engine: IoEngine,
    pub labels: Labels,
    /// Whether the run gets the host's SSH signing agent: never from the
    /// request, only from who asked for the run.
    // [spec:ars:req:sandbox.run.ssh-agent-grant]
    pub ssh_agent: bool,
    /// The image and kernel generations the run boots, resolved before it
    /// starts; a backend boots these and looks for no other.
    // [spec:ars:req:sandbox.daemon.images]
    pub boot_image: Option<Version>,
    pub boot_kernel: Option<Version>,
}

impl ValidatedRun {
    pub fn image_version(&self) -> Result<&Version> {
        self.boot_image
            .as_ref()
            .with_context(|| format!("no generation of {} was resolved for the run", self.image))
    }
}

// [spec:ars:req:sandbox.run.secrets-at-rest+1]
impl fmt::Debug for ValidatedRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env: Vec<&str> = self.env.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("ValidatedRun")
            .field("image", &self.image)
            .field("platform", &self.platform)
            .field("command", &self.command)
            .field("env", &env)
            .field("files", &self.files)
            .field("volumes", &self.volumes)
            .field("bridges", &self.bridges)
            .field("network", &self.network)
            .field("stdio", &self.stdio)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("timeout", &self.timeout)
            .field("scratch_bytes", &self.scratch_bytes)
            .field("io_engine", &self.io_engine)
            .field("labels", &self.labels)
            .field("ssh_agent", &self.ssh_agent)
            .field(
                "boot_image",
                &self.boot_image.as_ref().map(|v| &v.meta.image),
            )
            .field(
                "boot_kernel",
                &self.boot_kernel.as_ref().map(|v| &v.meta.image),
            )
            .finish()
    }
}

// [spec:ars:req:sandbox.run]
// [spec:ars:req:macos-linux.platform.validation]
pub fn validate_request(config: &Config, request: &RunRequest) -> Result<ValidatedRun> {
    let sandbox = config
        .sandbox
        .as_ref()
        .context("no [sandbox] table in config")?;
    ensure!(!request.image.trim().is_empty(), "image must be nonempty");
    check_admitted(config, &request.image)?;
    let platform = match request.platform.as_deref() {
        Some(raw) => raw.parse::<Platform>().context("platform")?,
        None => config.sandbox_platform(),
    };
    config
        .backend
        .check_guest_platform(platform)
        .context("platform")?;
    if let Some(command) = &request.command {
        ensure!(
            !command.is_empty() && !command[0].is_empty(),
            "command must be nonempty when set"
        );
    } else if !platform.is_linux()
        && matches!(
            config.backend,
            Backend::Crabapple | Backend::WindowsHyperv | Backend::WindowsKvm
        )
        && config.windows_kvm.uvm_image.is_none()
    {
        bail!(
            "{:?} ({platform}) sandbox runs require an explicit command",
            config.backend
        );
    }

    let vcpus = match request.vcpus {
        Some(v) => validate_vm_vcpus(config.backend, platform, Some(v), v, "run")?,
        None => sandbox.vcpus(),
    };
    // [spec:ars:req:sandbox.daemon.readiness]
    ensure!(
        vcpus <= sandbox.max_vcpus(),
        "vcpus: {vcpus} is more than the {} a run may have",
        sandbox.max_vcpus()
    );
    let memory_mib = match request.memory_mib {
        Some(m) => {
            validate_vm_memory_mib(config.backend, platform, m, "run")?;
            m
        }
        None => sandbox.memory_mib(),
    };
    ensure!(
        memory_mib <= sandbox.max_memory_mib(),
        "memory_mib: {memory_mib} is more than the {} a run may have",
        sandbox.max_memory_mib()
    );
    let timeout_secs = request.timeout_secs.unwrap_or(sandbox.timeout_secs);
    ensure!(timeout_secs >= 1, "timeout_secs must be at least 1");
    let scratch_bytes = scratch_bytes(sandbox.scratch.0, request.scratch_mib)?;
    validate_labels(&request.labels)?;

    let mut seen_files = HashSet::new();
    let mut files = Vec::with_capacity(request.files.len());
    for f in &request.files {
        let decoded = f.decode_for(platform)?;
        ensure!(
            seen_files.insert(decoded.guest_path.clone()),
            "duplicate inline file path {:?}",
            decoded.guest_path
        );
        files.push(decoded);
    }

    let mut seen_vol_names = HashSet::new();
    let mut seen_vol_paths = HashSet::new();
    let mut volumes = request.volumes.clone();
    for v in &volumes {
        validate_name(&v.name)?;
        check_guest_path(platform, &v.guest_path, "volumes.guest_path")?;
        ensure!(
            v.size_mib >= 16,
            "volume {:?}: size_mib must be at least 16",
            v.name
        );
        ensure!(
            seen_vol_names.insert(v.name.clone()),
            "duplicate volume name {:?}",
            v.name
        );
        ensure!(
            seen_vol_paths.insert(v.guest_path.clone()),
            "duplicate volume mount path {:?}",
            v.guest_path
        );
    }
    // Acquire locks in canonical order so concurrent multi-volume runs cannot deadlock.
    volumes.sort_by(|a, b| a.name.cmp(&b.name));

    let bridges = resolve_bridges(&request.bridges, &sandbox.bridges)?;
    let network = ResolvedNetwork::resolve(&request.network)?;

    Ok(ValidatedRun {
        image: request.image.clone(),
        platform,
        command: request.command.clone(),
        env: request
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        files,
        volumes,
        bridges,
        network,
        stdio: request.stdio,
        vcpus,
        memory_mib,
        timeout: Duration::from_secs(timeout_secs),
        scratch_bytes,
        io_engine: sandbox.io_engine,
        labels: request.labels.clone(),
        ssh_agent: false,
        boot_image: None,
        boot_kernel: None,
    })
}

/// The scratch disk a run asked for, at most the sandbox's own.
// [spec:ars:req:sandbox.run.scratch]
fn scratch_bytes(sandbox_bytes: u64, asked_mib: Option<u64>) -> Result<u64> {
    let Some(mib) = asked_mib else {
        return Ok(sandbox_bytes);
    };
    let limit = sandbox_bytes >> 20;
    ensure!(
        (MIN_SCRATCH_MIB..=limit).contains(&mib),
        "scratch_mib: {mib} is not within {MIN_SCRATCH_MIB}..={limit}, the sandbox's scratch"
    );
    Ok(mib << 20)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use base64::{Engine, engine::general_purpose::STANDARD};
    use indexmap::IndexMap;

    use arsonist_client::RunIo;

    use super::*;
    use crate::sandbox::{
        io::{BridgeSpec, GuestEndpoint},
        network::NetworkMode,
        runtime::SandboxManager,
        trust::Peer,
    };

    fn sample_config() -> Config {
        Config::parse(
            r#"
[runner]
command = ["/bin/true"]

[sandbox]
max_concurrent = 2
timeout_secs = 60
scratch = "1G"

[sandbox.bridges.doop-mcp]
kind = "tcp"
port = 4400

[pools.linux]
image = "ghcr.io/example/worker:latest"
count = 3
memory = "2G"
"#,
            Path::new("c.toml"),
            8,
        )
        .unwrap()
    }

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn request_validation_checks_sandbox_limits() {
        let cfg = sample_config();
        let valid = RunRequest {
            command: Some(vec!["/bin/sh".into(), "-c".into(), "echo hi".into()]),
            env: IndexMap::from([("A".into(), "1".into())]),
            files: vec![
                InlineFile {
                    guest_path: "/tmp/a.txt".into(),
                    content: Some("hello".into()),
                    content_base64: None,
                    mode: 0o600,
                },
                InlineFile {
                    guest_path: "/tmp/b.bin".into(),
                    content: None,
                    content_base64: Some(STANDARD.encode(b"\x00\xff")),
                    mode: 0o644,
                },
            ],
            volumes: vec![
                VolumeMount {
                    name: "tenant_z".into(),
                    guest_path: "/home/z".into(),
                    size_mib: 64,
                },
                VolumeMount {
                    name: "tenant_a".into(),
                    guest_path: "/home/a".into(),
                    size_mib: 64,
                },
            ],
            bridges: vec![BridgeSpec {
                name: "doop-mcp".into(),
                guest: GuestEndpoint::Tcp { port: 4400 },
            }],
            network: NetworkMode::None,
            vcpus: Some(2),
            memory_mib: Some(512),
            timeout_secs: Some(30),
            ..RunRequest::new("ghcr.io/example/worker:latest")
        };
        let out = validate_request(&cfg, &valid).unwrap();
        assert_eq!(out.files[0].data, b"hello");
        assert_eq!(out.files[1].data, b"\x00\xff");
        assert_eq!(out.volumes[0].name, "tenant_a");
        assert_eq!(out.volumes[1].name, "tenant_z");
        assert_eq!(out.network, ResolvedNetwork::None);

        let mut bad_file = valid.clone();
        bad_file.files[0].guest_path = "../escape".into();
        assert!(validate_request(&cfg, &bad_file).is_err());

        let mut bad_bridge = valid.clone();
        bad_bridge.bridges[0].name = "disallowed".into();
        assert!(validate_request(&cfg, &bad_bridge).is_err());

        let mut bad_vcpus = valid.clone();
        bad_vcpus.vcpus = Some(3);
        assert!(validate_request(&cfg, &bad_vcpus).is_err());

        let mut dup_vol = valid.clone();
        dup_vol.volumes[1].name = "tenant_z".into();
        assert!(validate_request(&cfg, &dup_vol).is_err());
    }

    // [spec:ars:req:sandbox.run.scratch/test]
    #[test]
    fn scratch_stays_within_the_sandboxs() {
        let cfg = sample_config();
        let ask = |scratch_mib| RunRequest {
            command: Some(vec!["/bin/true".into()]),
            scratch_mib,
            ..RunRequest::new("img")
        };
        let bytes = |mib| validate_request(&cfg, &ask(mib)).map(|run| run.scratch_bytes);
        assert_eq!(bytes(None).unwrap(), 1 << 30);
        assert_eq!(bytes(Some(256)).unwrap(), 256 << 20);
        assert_eq!(bytes(Some(1024)).unwrap(), 1 << 30);
        assert!(bytes(Some(1025)).is_err());
        assert!(bytes(Some(MIN_SCRATCH_MIB - 1)).is_err());
    }

    // [spec:ars:req:sandbox.run.labels/test]
    #[test]
    fn requests_keep_their_labels() {
        let cfg = sample_config();
        let labels: Labels = [("cicada/job".to_string(), "4711".to_string())].into();
        let run = RunRequest {
            command: Some(vec!["/bin/true".into()]),
            labels: labels.clone(),
            ..RunRequest::new("img")
        };
        assert_eq!(validate_request(&cfg, &run).unwrap().labels, labels);
        let bad = RunRequest {
            labels: [("bad key".to_string(), String::new())].into(),
            ..run
        };
        assert!(validate_request(&cfg, &bad).is_err());
    }

    // [spec:ars:req:sandbox.run.labels/test]
    #[test]
    fn listings_return_a_runs_labels() {
        let dir = std::env::temp_dir().join(format!("arsonist-labels-{}", std::process::id()));
        let text = format!(
            "state_dir = {:?}\n\n[runner]\ncommand = [\"/bin/true\"]\n\n[firecracker]\ninit = \"/nonexistent/arsonist-init\"\n\n[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\nmax_concurrent = 1\n",
            dir.display().to_string()
        );
        let config = Config::parse(&text, Path::new("c.toml"), 8).unwrap();
        crate::sandbox::images::plant_run(&config, "ghcr.io/example/ci:1");
        let manager = SandboxManager::new(config.into()).unwrap();
        let labels: Labels = [("cicada/job".to_string(), "4711".to_string())].into();
        let request = RunRequest {
            command: Some(vec!["/bin/true".into()]),
            labels: labels.clone(),
            ..RunRequest::new("ghcr.io/example/ci:1")
        };
        let mut listed = Vec::new();
        // The run lists before its guest boots, which this host cannot do.
        let booted = manager.run_as(&Peer::in_process(), &request, RunIo::discard(), |_| {
            listed = manager.list_runs();
        });
        assert!(booted.is_err());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].labels, labels);
        assert!(manager.list_runs().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    // [spec:ars:req:sandbox.run.secrets-at-rest+1/test]
    #[test]
    fn debug_leaves_out_env_and_files() {
        let cfg = sample_config();
        let run = RunRequest {
            command: Some(vec!["/bin/true".into()]),
            env: IndexMap::from([("TOKEN".into(), "s3cret-env".into())]),
            files: vec![InlineFile::new("/etc/key", b"s3cret-file", 0o600)],
            ..RunRequest::new("img")
        };
        let validated = validate_request(&cfg, &run).unwrap();
        for shown in [
            format!("{run:?}"),
            format!("{validated:?}"),
            format!("{validated:#?}"),
        ] {
            assert!(
                shown.contains("TOKEN") && shown.contains("/etc/key"),
                "{shown}"
            );
            for secret in [
                "s3cret-env",
                "s3cret-file",
                &STANDARD.encode(b"s3cret-file"),
            ] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
    }

    // [spec:ars:req:macos-linux.platform.validation/test]
    // [spec:ars:def:macos-linux.platform.matrix/test]
    #[test]
    fn crabapple_sandbox_request_selects_linux_arm64_platform() -> Result<()> {
        struct Observed {
            mac_no_cmd_err: bool,
            platform: Platform,
            vcpus: u32,
            memory_mib: u64,
            command_none: bool,
            bad_platform_err: bool,
        }
        fn produce() -> Observed {
            let text = "backend = \"crabapple\"\n[sandbox]\nmax_concurrent = 1\nvcpus = 2\nmemory = \"4G\"\n";
            let cfg = Config::parse(text, Path::new("c.toml"), 8).unwrap();
            let mac_no_cmd = RunRequest::new("ghcr.io/example/macos:1");
            let linux_req = RunRequest {
                platform: Some("linux/arm64".into()),
                vcpus: Some(1),
                memory_mib: Some(256),
                ..RunRequest::new("ghcr.io/example/alpine:latest")
            };
            let validated = validate_request(&cfg, &linux_req).unwrap();
            let bad = RunRequest {
                platform: Some("linux/amd64".into()),
                ..RunRequest::new("ghcr.io/example/alpine:latest")
            };
            Observed {
                mac_no_cmd_err: validate_request(&cfg, &mac_no_cmd).is_err(),
                platform: validated.platform,
                vcpus: validated.vcpus,
                memory_mib: validated.memory_mib,
                command_none: validated.command.is_none(),
                bad_platform_err: validate_request(&cfg, &bad).is_err(),
            }
        }
        fn check(
            Observed {
                mac_no_cmd_err,
                platform,
                vcpus,
                memory_mib,
                command_none,
                bad_platform_err,
            }: Observed,
        ) -> Result<()> {
            ensure!(mac_no_cmd_err);
            ensure!(platform == Platform::LinuxArm64, "{platform}");
            ensure!(vcpus == 1, "{vcpus}");
            ensure!(memory_mib == 256, "{memory_mib}");
            ensure!(command_none);
            ensure!(bad_platform_err);
            Ok(())
        }
        check(produce())
    }
}
