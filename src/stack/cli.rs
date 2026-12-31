//! The `stack` command group.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::Subcommand;

use super::file::DEFAULT_STACK_FILE;
use super::{Endpoint, Stack, StackVolumes, network};
use crate::config::Config;

#[derive(Debug, Subcommand)]
pub enum StackCommand {
    /// Register a stack file's stack, convert its images, and start its units.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Up {
        #[arg(short, long, default_value = DEFAULT_STACK_FILE)]
        file: PathBuf,
        /// Return once every service is ready and every job has completed,
        /// and fail if one does not.
        #[arg(long)]
        wait: bool,
        /// Start or restart only these units; the whole stack is still
        /// registered.
        units: Vec<String>,
    },
    /// Stop a stack's units and remove them, its addresses, network rules
    /// and registration.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Down {
        stack: String,
        /// Delete the stack's volumes too.
        #[arg(long)]
        volumes: bool,
    },
    /// List the registered stacks.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Ls,
    /// Each unit's kind, state, readiness, address, published ports and
    /// image.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Ps { stack: Option<String> },
    /// Show or follow a stack's logs, or one unit's.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Logs {
        stack: String,
        unit: Option<String>,
        #[arg(short, long)]
        follow: bool,
        /// As journalctl takes it, e.g. "-1h" or "today" (Linux only).
        #[arg(long, allow_hyphen_values = true)]
        since: Option<String>,
    },
    /// Start a stack's units, or the units named.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Start { stack: String, units: Vec<String> },
    /// Stop a stack's units, or the units named, each before the units it
    /// starts after.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Stop { stack: String, units: Vec<String> },
    /// Stop and start a stack's units, or the units named.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Restart { stack: String, units: Vec<String> },
    /// Convert a stack file's images without registering it.
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    Pull {
        #[arg(short, long, default_value = DEFAULT_STACK_FILE)]
        file: PathBuf,
    },
    /// Print a stack file's resolved definition: what `stack up` would
    /// register.
    Config {
        #[arg(short, long, default_value = DEFAULT_STACK_FILE)]
        file: PathBuf,
    },
    /// List retained immutable releases of a stack.
    // [spec:ars:req:stack.release.history]
    Releases { stack: String },
    /// Show the unified diff between two retained releases of a stack.
    // [spec:ars:req:stack.release.history]
    Diff { stack: String, from: u64, to: u64 },
    /// Roll a stack back to a retained release (defaults to the previous one).
    // [spec:ars:req:stack.release.rollback]
    #[cfg(target_os = "linux")]
    Rollback {
        stack: String,
        release: Option<u64>,
        #[arg(long)]
        wait: bool,
    },
    /// Open an interactive PTY session inside a running stack unit.
    // [spec:ars:req:stack.exec.pty]
    #[cfg(target_os = "linux")]
    Exec {
        stack: String,
        unit: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// The stack firewall, which every unit needs before it boots.
    #[command(subcommand)]
    Network(StackNetworkCommand),
    /// The publish proxy, which passes tls publishes to their units by
    /// server name.
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Publish(StackPublishCommand),
    /// List, export, import or remove a stack's volumes.
    #[command(subcommand)]
    Volume(StackVolumeCommand),
    /// Boot one VM for a unit and supervise it until it exits: the start
    /// command of the unit's systemd service.
    #[cfg(target_os = "linux")]
    Run {
        /// <stack>:<unit>
        unit: String,
    },
    /// Run the single-process macOS stack supervisor embedding the userspace
    /// stack router until SIGTERM.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    RunSupervisor,
}

#[derive(Debug, Subcommand)]
pub enum StackNetworkCommand {
    /// Load the stack firewall for every registered unit and enable
    /// forwarding.
    Up,
    /// Remove the stack firewall; refused while any unit's tap exists.
    Down,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Subcommand)]
pub enum StackPublishCommand {
    /// Listen on every host port published as tls and pass each connection
    /// to the unit its ClientHello's server name picks, following the
    /// routes stack commands write, until SIGTERM.
    /// arsonist-publish.service runs this.
    Run {
        /// The routes' directory to read, the one under the configured
        /// state directory unless given; given, the configuration is not
        /// read.
        #[arg(long)]
        routes: Option<PathBuf>,
    },
    /// Join the proxy, running as process PID in a network namespace of
    /// its own, to the host: arsonist-publish.service runs this as root
    /// once the proxy has started, in the proxy's namespace, which it
    /// leaves for the host's first.
    Wire {
        pid: u32,
        /// The host's network namespace.
        #[arg(long, env = "ARSONIST_HOST_NETNS", default_value = "/proc/1/ns/net")]
        host_net: PathBuf,
    },
    /// Tell systemd the proxy, running as process PID, is reloading, and
    /// ask it to hand its listening sockets to a new process started from
    /// its own path, then finish the connections it carries:
    /// arsonist-publish.service's ExecReload runs this.
    Reload { pid: u32 },
}

#[derive(Debug, Subcommand)]
pub enum StackVolumeCommand {
    /// List a stack's volumes, their sizes and whether a boot holds them.
    Ls { stack: String },
    /// Write a volume's raw ext4 image: sparse to a file, every byte to
    /// standard output. Refused while a boot holds the volume.
    Export {
        stack: String,
        volume: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Replace a volume, or make it, from a raw ext4 image read from a file
    /// or standard input, exported from a volume of the same name. Refused
    /// while a boot holds the volume.
    Import {
        stack: String,
        volume: String,
        #[arg(short, long)]
        input: Option<PathBuf>,
    },
    /// Delete a volume. Refused while a boot holds it.
    Rm { stack: String, volume: String },
    /// Back up a stack volume to Proxmox Backup Server via proxmox-backup-client.
    // [spec:ars:req:proxmox.pbs.backup]
    Backup {
        stack: String,
        volume: String,
        #[arg(long)]
        repository: Option<String>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        backup_id: Option<String>,
    },
    /// Restore a stack volume atomically from a Proxmox Backup Server snapshot.
    // [spec:ars:req:proxmox.pbs.restore]
    Restore {
        stack: String,
        volume: String,
        snapshot: String,
        #[arg(long)]
        repository: Option<String>,
        #[arg(long)]
        namespace: Option<String>,
    },
}

impl StackCommand {
    /// Whether it prints a listing, which may be piped into `head`.
    pub fn lists(&self) -> bool {
        #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
        if matches!(self, StackCommand::Ls | StackCommand::Ps { .. }) {
            return true;
        }
        matches!(
            self,
            StackCommand::Config { .. }
                | StackCommand::Releases { .. }
                | StackCommand::Diff { .. }
                | StackCommand::Volume(StackVolumeCommand::Ls { .. })
        )
    }
}

/// Runs a `stack` command, returning the exit status to leave with.
pub fn run(config_path: &Path, command: StackCommand) -> Result<ExitCode> {
    #[cfg(target_os = "linux")]
    use super::ops::{self, Act};
    #[cfg(target_os = "linux")]
    let act = |stack: &str, units: &[String], act| ops::act(config_path, stack, units, act);
    match command {
        // [spec:ars:req:stack.cli.up]
        // [spec:ars:req:macos-linux.stacks.supervisor]
        #[cfg(target_os = "linux")]
        StackCommand::Up { file, wait, units } => ops::up(config_path, &file, wait, &units),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Up { file, wait, units } => {
            crate::apple::stacks::up(config_path, &file, wait, &units)
        }
        // [spec:ars:req:stack.cli.down]
        #[cfg(target_os = "linux")]
        StackCommand::Down { stack, volumes } => ops::down(config_path, &stack, volumes),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Down { stack, volumes } => {
            crate::apple::stacks::down(config_path, &stack, volumes)
        }
        // [spec:ars:req:stack.cli.ops]
        #[cfg(target_os = "linux")]
        StackCommand::Ls => ops::ls(config_path),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Ls => crate::apple::stacks::ls(config_path),
        #[cfg(target_os = "linux")]
        StackCommand::Ps { stack } => ops::ps(config_path, stack.as_deref()),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Ps { stack } => crate::apple::stacks::ps(config_path, stack.as_deref()),
        #[cfg(target_os = "linux")]
        StackCommand::Logs {
            stack,
            unit,
            follow,
            since,
        } => ops::logs(
            config_path,
            &stack,
            unit.as_deref(),
            follow,
            since.as_deref(),
        ),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Logs {
            stack,
            unit,
            follow,
            since: _,
        } => crate::apple::stacks::logs(config_path, &stack, unit.as_deref(), follow),
        #[cfg(target_os = "linux")]
        StackCommand::Start { stack, units } => act(&stack, &units, Act::Start),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Start { stack, units } => crate::apple::stacks::act(
            config_path,
            &stack,
            &units,
            crate::apple::stacks::UnitAction::Start,
        ),
        #[cfg(target_os = "linux")]
        StackCommand::Stop { stack, units } => act(&stack, &units, Act::Stop),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Stop { stack, units } => crate::apple::stacks::act(
            config_path,
            &stack,
            &units,
            crate::apple::stacks::UnitAction::Stop,
        ),
        #[cfg(target_os = "linux")]
        StackCommand::Restart { stack, units } => act(&stack, &units, Act::Restart),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Restart { stack, units } => crate::apple::stacks::act(
            config_path,
            &stack,
            &units,
            crate::apple::stacks::UnitAction::Restart,
        ),
        #[cfg(target_os = "linux")]
        StackCommand::Pull { file } => ops::pull(config_path, &file),
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::Pull { file } => crate::apple::stacks::pull(config_path, &file),
        StackCommand::Config { file } => {
            print!("{}", toml::to_string(&Stack::load(&file)?)?);
            Ok(())
        }
        // [spec:ars:req:stack.release.history]
        StackCommand::Releases { stack } => {
            let cfg = Config::load(config_path)?;
            let lock = super::StacksLock::acquire(&cfg.state_dir)?;
            let active = super::releases::active_release(&lock, &stack)?;
            let releases = super::releases::list_releases(&lock, &stack)?;
            println!("{:<8} {:<22} {:<8} DIGEST", "RELEASE", "CREATED", "DEPLOY");
            for rel in releases {
                let mark = if Some(rel.release) == active {
                    "*"
                } else {
                    " "
                };
                let deploy = match rel.deploy {
                    super::DeployMode::Replace => "replace",
                    super::DeployMode::Overlap => "overlap",
                };
                println!(
                    "{mark}{:<7} {:<22} {:<8} {}",
                    rel.release,
                    rel.created_at,
                    deploy,
                    &rel.definition_sha256[..12.min(rel.definition_sha256.len())]
                );
            }
            Ok(())
        }
        // [spec:ars:req:stack.release.history]
        StackCommand::Diff { stack, from, to } => {
            let cfg = Config::load(config_path)?;
            let lock = super::StacksLock::acquire(&cfg.state_dir)?;
            let diff = super::releases::diff_releases(&lock, &stack, from, to)?;
            print!("{diff}");
            Ok(())
        }
        // [spec:ars:req:stack.release.rollback]
        #[cfg(target_os = "linux")]
        StackCommand::Rollback {
            stack,
            release,
            wait,
        } => {
            ops::rollback(config_path, &stack, release, wait)?;
            Ok(())
        }
        // [spec:ars:req:stack.exec.pty]
        #[cfg(target_os = "linux")]
        StackCommand::Exec {
            stack,
            unit,
            command,
        } => {
            let code = super::exec::run_cli(config_path, &stack, &unit, command)?;
            return Ok(ExitCode::from(code.clamp(0, 255) as u8));
        }
        StackCommand::Network(StackNetworkCommand::Up) => network::up(&Config::load(config_path)?),
        StackCommand::Network(StackNetworkCommand::Down) => {
            network::down(&Config::load(config_path)?)
        }
        StackCommand::Volume(command) => run_volume(config_path, command),
        // [spec:ars:req:stack.network.tls]
        #[cfg(target_os = "linux")]
        StackCommand::Publish(StackPublishCommand::Run { routes }) => {
            let dir = match routes {
                Some(dir) => dir,
                None => super::tls_routes::routes_dir(&Config::load(config_path)?.state_dir),
            };
            super::proxy::run(&dir)
        }
        #[cfg(target_os = "linux")]
        StackCommand::Publish(StackPublishCommand::Wire { pid, host_net }) => {
            super::proxy_wire::wire(&Config::load(config_path)?, pid, &host_net)
        }
        // [spec:ars:req:stack.network.tls.reload]
        #[cfg(target_os = "linux")]
        StackCommand::Publish(StackPublishCommand::Reload { pid }) => {
            super::proxy_reload::reload(pid)
        }
        // [spec:ars:req:stack.lifecycle]
        #[cfg(target_os = "linux")]
        StackCommand::Run { unit } => {
            let code = super::supervisor::run(config_path, &unit)?;
            return Ok(ExitCode::from(code));
        }
        // [spec:ars:req:macos-linux.stacks.supervisor]
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        StackCommand::RunSupervisor => crate::apple::stacks::run_supervisor(config_path),
    }
    .map(|()| ExitCode::SUCCESS)
}

fn size(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MiB", bytes >> 20)
    }
}

// [spec:ars:req:stack.volumes.transfer]
fn run_volume(config_path: &Path, command: StackVolumeCommand) -> Result<()> {
    let state_dir = Config::load(config_path)?.state_dir;
    match command {
        // [spec:ars:req:stack.cli.ops]
        StackVolumeCommand::Ls { stack } => {
            let volumes = StackVolumes::new(&state_dir, &stack)?.list()?;
            println!("{:<32} {:>10}  IN USE", "NAME", "SIZE");
            for v in volumes {
                let in_use = if v.locked { "yes" } else { "no" };
                println!("{:<32} {:>10}  {in_use}", v.name, size(v.bytes));
            }
            Ok(())
        }
        StackVolumeCommand::Export {
            stack,
            volume,
            output,
        } => {
            let volumes = StackVolumes::new(&state_dir, &stack)?;
            match output {
                Some(path) => volumes.export(&volume, Endpoint::Path(&path)),
                None => {
                    // A plain file, so the image passes through no line buffering.
                    let mut stdout = File::from(io::stdout().as_fd().try_clone_to_owned()?);
                    volumes.export(&volume, Endpoint::Stream(&mut stdout))
                }
            }?;
            Ok(())
        }
        StackVolumeCommand::Import {
            stack,
            volume,
            input,
        } => {
            let volumes = StackVolumes::new(&state_dir, &stack)?;
            match input {
                Some(path) => volumes.import(&volume, Endpoint::Path(&path)),
                None => {
                    let mut stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
                    volumes.import(&volume, Endpoint::Stream(&mut stdin))
                }
            }?;
            Ok(())
        }
        StackVolumeCommand::Rm { stack, volume } => {
            if !StackVolumes::new(&state_dir, &stack)?.remove(&volume)? {
                bail!("stack {stack} has no volume {volume}");
            }
            Ok(())
        }
        // [spec:ars:req:proxmox.pbs.backup]
        StackVolumeCommand::Backup {
            stack,
            volume,
            repository,
            namespace,
            backup_id,
        } => {
            let cfg = Config::load(config_path)?;
            let req = arsonist_client::remote::VolumeBackupRequest {
                repository: repository.unwrap_or_default(),
                namespace,
                backup_id,
            };
            let mut zfs = crate::proxmox::HostZfsCli;
            let mut pbs = crate::proxmox::HostPbsClient;
            let res = crate::proxmox::backup_stack_volume(
                &cfg, &stack, &volume, &req, &mut zfs, &mut pbs,
            )?;
            println!("{} ({} bytes)", res.snapshot, res.bytes_uploaded);
            Ok(())
        }
        // [spec:ars:req:proxmox.pbs.restore]
        StackVolumeCommand::Restore {
            stack,
            volume,
            snapshot,
            repository,
            namespace,
        } => {
            let cfg = Config::load(config_path)?;
            let req = arsonist_client::remote::VolumeRestoreRequest {
                repository: repository.unwrap_or_default(),
                namespace,
                snapshot,
            };
            let mut pbs = crate::proxmox::HostPbsClient;
            let len = crate::proxmox::restore_stack_volume(&cfg, &stack, &volume, &req, &mut pbs)?;
            println!("restored {stack}:{volume} ({len} bytes)");
            Ok(())
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: StackCommand,
    }

    fn parse(args: &[&str]) -> StackCommand {
        Cli::try_parse_from(std::iter::once("stack").chain(args.iter().copied()))
            .unwrap()
            .command
    }

    // [spec:ars:req:stack.cli.up/test]
    #[test]
    fn up_reads_stack_toml_unless_given_a_file() {
        let StackCommand::Up { file, wait, units } = parse(&["up"]) else {
            panic!("up");
        };
        assert_eq!(file, Path::new("stack.toml"));
        assert!(!wait && units.is_empty());
        let StackCommand::Up { file, wait, units } = parse(&[
            "up",
            "-f",
            "/srv/cicada/stack.toml",
            "--wait",
            "fdb",
            "server",
        ]) else {
            panic!("up");
        };
        assert_eq!(file, Path::new("/srv/cicada/stack.toml"));
        assert!(wait);
        assert_eq!(units, ["fdb", "server"]);
    }

    // [spec:ars:req:stack.cli.down/test]
    // [spec:ars:req:stack.cli.ops/test]
    #[test]
    fn stack_commands_parse_their_arguments() {
        let StackCommand::Down { stack, volumes } = parse(&["down", "cicada", "--volumes"]) else {
            panic!("down");
        };
        assert_eq!((stack.as_str(), volumes), ("cicada", true));
        assert!(matches!(
            parse(&["down", "cicada"]),
            StackCommand::Down { volumes: false, .. }
        ));
        assert!(matches!(parse(&["ls"]), StackCommand::Ls));
        assert!(matches!(parse(&["ps"]), StackCommand::Ps { stack: None }));
        let StackCommand::Logs {
            stack,
            unit,
            follow,
            since,
        } = parse(&["logs", "cicada", "server", "-f", "--since", "-1h"])
        else {
            panic!("logs");
        };
        assert_eq!(
            (stack.as_str(), unit.as_deref(), follow, since.as_deref()),
            ("cicada", Some("server"), true, Some("-1h"))
        );
        let StackCommand::Restart { stack, units } = parse(&["restart", "cicada", "server"]) else {
            panic!("restart");
        };
        assert_eq!(
            (stack.as_str(), units.as_slice()),
            ("cicada", &["server".to_string()][..])
        );
        assert!(matches!(
            parse(&["start", "cicada"]),
            StackCommand::Start { .. }
        ));
        assert!(matches!(
            parse(&["stop", "cicada"]),
            StackCommand::Stop { .. }
        ));
        let StackCommand::Pull { file } = parse(&["pull", "-f", "x.toml"]) else {
            panic!("pull");
        };
        assert_eq!(file, Path::new("x.toml"));
        assert!(matches!(parse(&["config"]), StackCommand::Config { .. }));
        assert!(matches!(
            parse(&["volume", "ls", "cicada"]),
            StackCommand::Volume(StackVolumeCommand::Ls { .. })
        ));
        assert!(parse(&["ps"]).lists() && parse(&["config"]).lists());
        assert!(!parse(&["up"]).lists() && !parse(&["run", "cicada:fdb"]).lists());
        assert!(Cli::try_parse_from(["stack", "down"]).is_err());
    }

    #[test]
    fn volume_commands_parse_their_arguments() {
        let volume = |args: &[&str]| {
            let args: Vec<&str> = std::iter::once("volume")
                .chain(args.iter().copied())
                .collect();
            match parse(&args) {
                StackCommand::Volume(command) => format!("{command:?}"),
                other => panic!("{other:?}"),
            }
        };
        for (args, parsed) in [
            (
                &["export", "cicada", "fdb-data", "-o", "/srv/fdb.img"][..],
                r#"Export { stack: "cicada", volume: "fdb-data", output: Some("/srv/fdb.img") }"#,
            ),
            (
                &["import", "cicada", "fdb-data"],
                r#"Import { stack: "cicada", volume: "fdb-data", input: None }"#,
            ),
            (
                &["rm", "cicada", "fdb-data"],
                r#"Rm { stack: "cicada", volume: "fdb-data" }"#,
            ),
            (
                &["backup", "cicada", "fdb-data", "--namespace", "prod"],
                r#"Backup { stack: "cicada", volume: "fdb-data", repository: None, namespace: Some("prod"), backup_id: None }"#,
            ),
            (
                &[
                    "restore",
                    "cicada",
                    "fdb-data",
                    "host/cicada/2026",
                    "--repository",
                    "pbs:tank",
                ],
                r#"Restore { stack: "cicada", volume: "fdb-data", snapshot: "host/cicada/2026", repository: Some("pbs:tank"), namespace: None }"#,
            ),
        ] {
            assert_eq!(volume(args), parsed);
        }
        let without_snapshot = ["stack", "volume", "restore", "cicada", "fdb-data"];
        assert!(Cli::try_parse_from(without_snapshot).is_err());
    }

    #[test]
    fn publish_commands_parse_their_arguments() {
        let StackCommand::Publish(StackPublishCommand::Wire { pid, host_net }) =
            parse(&["publish", "wire", "71", "--host-net", "/run/netns/h1"])
        else {
            panic!("publish wire");
        };
        assert_eq!((pid, host_net.as_path()), (71, Path::new("/run/netns/h1")));
        assert!(matches!(
            parse(&["publish", "reload", "71"]),
            StackCommand::Publish(StackPublishCommand::Reload { pid: 71 })
        ));
        assert!(matches!(
            parse(&["publish", "run"]),
            StackCommand::Publish(StackPublishCommand::Run { routes: None })
        ));
    }

    #[test]
    fn volume_sizes_read_in_mib_or_gib() {
        assert_eq!(size(512 << 20), "512 MiB");
        assert_eq!(size(3 << 29), "1.5 GiB");
    }
}
