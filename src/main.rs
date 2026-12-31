use std::fs::{self, File};
use std::io::{self, BufWriter};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use arsonist::config::{Config, DEFAULT_CONFIG_PATH, Images};
use arsonist::sandbox::{cli as sandbox_cli, network::NetworkMode, runtime::RunRequest};
use arsonist::{error, host, images, info, log, net, slot};
use indexmap::IndexMap;

// [spec:ars:req:build.recipe.schema]
styx_embed_macros::embed_files!(
    "crates/arsonist-build/src/recipe.schema.styx",
    "crates/arsonist-build/src/lock.schema.styx",
);

/// Single-use VMs, booted from OCI images.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(long, global = true, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    /// Run the command as the Windows service the service control manager
    /// started this process for, as `arsonist install` registers each one.
    #[cfg(windows)]
    #[arg(long, hide = true)]
    service: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inside a macOS guest: get the job from the host and run its agent.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    MacosGuest {
        /// The interface the host's network is on.
        #[arg(long, default_value = "en0")]
        interface: String,
    },
    /// Inside a Windows Hyper-V guest: accept the job over AF_HYPERV and run it.
    #[cfg(windows)]
    WindowsGuest,
    /// Install what the host needs, and an example config.
    Setup {
        /// On Linux, install this arsonist-init beside arsonist in place of
        /// the one this build carries.
        #[arg(long)]
        init: Option<PathBuf>,
    },
    /// Run exactly the configured slots: systemd units on Linux, launchd
    /// daemons on macOS.
    Install {
        /// Print the definitions instead.
        #[arg(long)]
        print: bool,
    },
    /// The converted images, and each slot's state.
    Status,
    /// Inspect host readiness, KVM/vmbr bridges, and Proxmox VE coexistence.
    // [spec:ars:req:proxmox.kvm.coexistence]
    Doctor,
    #[command(subcommand)]
    Images(ImagesCommand),
    /// Build OCI images from Styx recipes, check recipes, or print schemas.
    Build(arsonist::build::cli::BuildArgs),
    #[command(subcommand)]
    Network(NetworkCommand),
    #[command(subcommand)]
    Slot(SlotCommand),
    #[command(subcommand)]
    Auth(AuthCommand),
    #[command(subcommand)]
    SshAgent(SshAgentCommand),
    /// Run the local Unix-socket daemon for on-demand sandboxes and volumes.
    Serve {
        /// Override the Unix socket path from [sandbox].socket.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Boot one ephemeral microVM, stream stdio, and exit with its status.
    Run {
        #[arg(long)]
        image: String,
        #[arg(long, value_enum)]
        platform: Option<arsonist::registry::Platform>,
        #[arg(long = "env", value_name = "KEY=VALUE")]
        envs: Vec<String>,
        #[arg(long = "file", value_name = "HOST:GUEST[:MODE]")]
        files: Vec<String>,
        #[arg(long = "volume", value_name = "NAME:GUEST_PATH[:SIZE_MIB]")]
        volumes: Vec<String>,
        #[arg(long = "bridge", value_name = "NAME:tcp:PORT|unix:PATH")]
        bridges: Vec<String>,
        #[arg(long, default_value = "egress")]
        network: String,
        #[arg(long)]
        vcpus: Option<u32>,
        #[arg(long)]
        memory_mib: Option<u64>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        no_stdio: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        direct: bool,
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Manage named persistent per-tenant sandbox volumes.
    #[command(subcommand)]
    Volume(VolumeCommand),
    /// Inspect or cancel active runs on the sandbox daemon.
    #[command(subcommand)]
    Sandbox(SandboxCommand),
    /// Manage host-local warm macOS VM snapshots.
    #[command(subcommand)]
    Snapshot(SnapshotCommand),
    /// Long-lived service VMs and jobs from an application's stack file.
    #[cfg(unix)]
    #[command(subcommand)]
    Stack(arsonist::stack::cli::StackCommand),
    /// The host mesh, which carries stack networks between hosts.
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Mesh(arsonist::mesh::cli::MeshCommand),
}

#[derive(Subcommand)]
enum ImagesCommand {
    /// Convert new releases of the kernel and the pools' images.
    Update,
    /// Pull and convert one OCI image (for on-demand sandboxes outside pools).
    Pull {
        image: String,
        /// Target guest platform (e.g. `linux/arm64`, `darwin/arm64`).
        #[arg(long)]
        platform: Option<arsonist::registry::Platform>,
    },
    /// Publish a directory's macOS disk.img, nvram.bin and macos.json as a
    /// new generation of a local image, named local/NAME[:TAG], which pools
    /// and sandboxes boot like a pulled one and the updater never pulls.
    Import {
        /// local/NAME[:TAG]
        image: String,
        directory: PathBuf,
    },
    /// From a stopped Tart VM, make a directory `images import` takes: a
    /// clone of its disk with this arsonist installed as the guest's
    /// bootstrap, started at the user's login. Run it as root.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    PrepareMacos {
        /// The Tart VM's directory, e.g. ~/.tart/vms/<name>; only read.
        #[arg(long, value_name = "VM_DIR")]
        from_tart: PathBuf,
        /// The image's user, who must log in automatically.
        #[arg(long, value_name = "USER")]
        guest_user: String,
        /// The directory to make; it must not exist.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Also copy a host file or directory onto the image, below /Users,
        /// /Applications, /Library, /opt or /usr/local, owned as the
        /// directory it lands in. Repeatable.
        #[arg(long = "install", value_name = "HOST_PATH=GUEST_PATH")]
        installs: Vec<String>,
    },
    /// Write an image's flattened filesystem as a tar, as a guest would see it.
    Export {
        image: String,
        #[arg(long, value_enum, default_value = "linux/amd64")]
        platform: arsonist::registry::Platform,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Inside a windows-kvm UVM's prep boot: unpack the container layer blobs
    /// staged in DIR\blobs and finalize each into its folder in DIR\layers.
    // Also built for tests everywhere, so they parse the prep job's argv.
    #[cfg(any(windows, test))]
    FinalizeLayers(arsonist::windows_kvm::uvm::FinalizeLayers),
}

#[derive(Subcommand)]
enum NetworkCommand {
    /// Enable forwarding and load the NAT and firewall rules.
    Up,
    Down,
}

#[derive(Subcommand)]
enum SlotCommand {
    /// Boot the slot's VM, one job at a time, until stopped.
    Run { slot: String },
    /// Empty the slot's cache disk from its next boot.
    ResetCache { slot: String },
    /// Show or follow a slot's logs (journald on Linux, os_log on macOS).
    Logs {
        slot: String,
        #[arg(short, long)]
        follow: bool,
        /// Time window for non-following output (e.g. "1h", "30m").
        #[arg(long, default_value = "1h")]
        last: String,
    },
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Save credentials for a registry; the password or token is read from stdin.
    Login {
        registry: String,
        #[arg(short, long)]
        username: String,
    },
}

#[derive(Subcommand)]
enum SshAgentCommand {
    /// The transit key as an authorized_keys line, to register with the git
    /// host.
    PublicKey,
    /// Answer as the guests' agent does, on a unix socket, to try it from
    /// the host: `SSH_AUTH_SOCK=<socket> ssh -T git@github.com`.
    Serve { socket: PathBuf },
}

#[derive(Subcommand)]
enum VolumeCommand {
    /// List named persistent sandbox volumes.
    List {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        direct: bool,
        #[arg(long)]
        json: bool,
    },
    /// Delete an unlocked named sandbox volume.
    Delete {
        name: String,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        direct: bool,
    },
}

#[derive(Subcommand)]
enum SandboxCommand {
    /// List active sandbox runs on the local daemon.
    List {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Cancel an active sandbox run on the local daemon.
    Cancel {
        id: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SnapshotCommand {
    /// List cached warm macOS VM snapshots.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Pre-warm macOS VM snapshots for configured slots or one sandbox image.
    Warm {
        /// Optional pulled image reference to pre-warm across sandbox slots.
        #[arg(long)]
        image: Option<String>,
    },
    /// Delete all cached warm macOS VM snapshots.
    Prune,
}

fn run_snapshot(config_path: &Path, cmd: SnapshotCommand) -> Result<()> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let config = Config::load(config_path)?;
        match cmd {
            SnapshotCommand::List { json } => {
                let snaps = arsonist::apple::snapshot::list_all(&config)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&snaps)?);
                } else if snaps.is_empty() {
                    println!("no snapshots");
                } else {
                    for s in snaps {
                        let state = if s.ready { "ready" } else { "incomplete" };
                        println!(
                            "{}\t{}\t{:.1} GiB\t{state}",
                            s.slot,
                            s.key,
                            (s.state_bytes >> 20) as f64 / 1024.0
                        );
                    }
                }
                Ok(())
            }
            SnapshotCommand::Warm { image } => {
                let count = arsonist::apple::snapshot::warm_all(&config, image.as_deref())?;
                println!("warmed {count} snapshot(s)");
                Ok(())
            }
            SnapshotCommand::Prune => {
                let removed = arsonist::apple::snapshot::prune_all(&config)?;
                println!("removed {removed} snapshot(s)");
                Ok(())
            }
        }
    }
    #[cfg(windows)]
    {
        let config = Config::load(config_path)?;
        match cmd {
            SnapshotCommand::List { json } => {
                let snaps = arsonist::windows::snapshot::list_all(&config)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&snaps)?);
                } else if snaps.is_empty() {
                    println!("no snapshots");
                } else {
                    for s in snaps {
                        let state = if s.ready { "ready" } else { "incomplete" };
                        println!(
                            "{}\t{}\t{:.1} GiB\t{state}",
                            s.slot,
                            s.key,
                            (s.state_bytes >> 20) as f64 / 1024.0
                        );
                    }
                }
                Ok(())
            }
            SnapshotCommand::Warm { image } => {
                let count = arsonist::windows::snapshot::warm_all(&config, image.as_deref())?;
                println!("warmed {count} snapshot(s)");
                Ok(())
            }
            SnapshotCommand::Prune => {
                let removed = arsonist::windows::snapshot::prune_all(&config)?;
                println!("removed {removed} snapshot(s)");
                Ok(())
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let config = Config::load(config_path)?;
        if config.backend != arsonist::backend::Backend::WindowsKvm {
            anyhow::bail!(
                "warm VM snapshots on Linux are supported with backend = \"windows-kvm\""
            );
        }
        match cmd {
            SnapshotCommand::List { json } => {
                let snaps = arsonist::windows_kvm::snapshot::list_all(&config)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&snaps)?);
                } else if snaps.is_empty() {
                    println!("no snapshots");
                } else {
                    for s in snaps {
                        let state = if s.ready { "ready" } else { "incomplete" };
                        println!(
                            "{}\t{}\t{:.1} GiB\t{state}",
                            s.slot,
                            s.key,
                            (s.state_bytes >> 20) as f64 / 1024.0
                        );
                    }
                }
                Ok(())
            }
            SnapshotCommand::Warm { image } => {
                let count = arsonist::windows_kvm::snapshot::warm_all(&config, image.as_deref())?;
                println!("warmed {count} snapshot(s)");
                Ok(())
            }
            SnapshotCommand::Prune => {
                let removed = arsonist::windows_kvm::snapshot::prune_all(&config)?;
                println!("removed {removed} snapshot(s)");
                Ok(())
            }
        }
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        windows,
        target_os = "linux"
    )))]
    {
        let _ = (config_path, cmd);
        anyhow::bail!(
            "warm VM snapshots are supported on Linux (windows-kvm), Apple silicon macOS, and Windows x86_64"
        )
    }
}

fn ssh_agent_config(config_path: &Path) -> Result<arsonist::config::SshAgent> {
    Config::load(config_path)?
        .ssh_agent
        .with_context(|| format!("no [ssh_agent] in {}", config_path.display()))
}

fn auth_file(config_path: &Path) -> Result<PathBuf> {
    auth_file_with_default(config_path, Path::new(DEFAULT_CONFIG_PATH))
}

/// Registry login and export work on a host with no configuration yet, but
/// only there: a named or broken configuration is never replaced by the
/// default credentials file, which would put the credentials somewhere the
/// operator did not ask for.
// [spec:ars:req:host.operations.auth-file]
fn auth_file_with_default(config_path: &Path, default_config: &Path) -> Result<PathBuf> {
    if config_path == default_config
        && matches!(fs::symlink_metadata(config_path), Err(e) if e.kind() == io::ErrorKind::NotFound)
    {
        return Ok(Images::default().auth_file);
    }
    Ok(Config::load(config_path)?.images.auth_file)
}

/// For commands whose output is piped into `head` and the like: end quietly
/// when the reader goes away, as Unix tools do, instead of panicking.
fn die_on_broken_pipe() {
    #[cfg(unix)]
    // SAFETY: setting a signal disposition before any threads exist.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// How often the Windows image updater service looks for new releases, as
/// the systemd timer and the launchd daemon do.
#[cfg(windows)]
const IMAGES_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// The Windows image updater service: `images update` every
/// [`IMAGES_EVERY`] until the service stops, which waits for the pass under
/// way. A pass that fails is tried again at the next.
// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
fn update_images_until_stopped(config_path: &Path) -> Result<()> {
    use arsonist::signals::{ControlEvent, Signals};

    log::set_category("images");
    let signals = Signals::listen(false)?;
    loop {
        if let Err(e) = Config::load(config_path).and_then(|config| images::update_all(&config)) {
            error!("{e:#}");
        }
        if signals.wait_control(Some(IMAGES_EVERY))? == Some(ControlEvent::Stop) {
            return Ok(());
        }
    }
}

fn run_images(config_path: &Path, command: ImagesCommand) -> Result<()> {
    match command {
        ImagesCommand::Update => {
            log::set_category("images");
            images::update_all(&Config::load(config_path)?)
        }
        ImagesCommand::Pull { image, platform } => {
            log::set_category("images");
            let config = Config::load(config_path)?;
            let platform = platform.unwrap_or_else(|| config.sandbox_platform());
            images::pull_one(&config, &image, platform)?;
            Ok(())
        }
        ImagesCommand::Import { image, directory } => {
            log::set_category("images");
            let version = images::import(&Config::load(config_path)?, &image, &directory)?;
            println!("{}", images::describe(&version.meta));
            Ok(())
        }
        ImagesCommand::Export {
            image,
            platform,
            output,
        } => {
            die_on_broken_pipe();
            let auth = auth_file(config_path)?;
            match output {
                Some(path) => {
                    images::export(&auth, &image, platform, BufWriter::new(File::create(path)?))
                }
                None => {
                    images::export(&auth, &image, platform, BufWriter::new(io::stdout().lock()))
                }
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        ImagesCommand::PrepareMacos {
            from_tart,
            guest_user,
            out,
            installs,
        } => {
            let installs = installs
                .iter()
                .map(|install| install.parse())
                .collect::<Result<Vec<images::macos::prepare::Install>>>()?;
            images::macos::prepare::prepare(&images::macos::prepare::Prepare {
                tart_vm: &from_tart,
                out: &out,
                user: &guest_user,
                arsonist: &std::env::current_exe()?,
                installs: &installs,
            })?;
            println!("{}", out.display());
            Ok(())
        }
        #[cfg(any(windows, test))]
        ImagesCommand::FinalizeLayers(finalize) => {
            log::set_category("images");
            finalize.run()
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    #[cfg(windows)]
    let service = cli.service;
    match cli.command {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        Command::MacosGuest { interface } => arsonist::apple::guest::run(&interface),
        #[cfg(windows)]
        Command::WindowsGuest => arsonist::windows::guest::run(),
        Command::Setup { init } => host::setup(&cli.config, init.as_deref()),
        Command::Install { print } => host::install(&Config::load(&cli.config)?, print),
        Command::Status => {
            die_on_broken_pipe();
            host::status(&Config::load(&cli.config)?)
        }
        Command::Doctor => host::doctor(&cli.config),
        #[cfg(windows)]
        Command::Images(ImagesCommand::Update) if service => {
            update_images_until_stopped(&cli.config)
        }
        Command::Images(command) => run_images(&cli.config, command),
        Command::Build(args) => return arsonist::build::cli::run(&cli.config, args),
        Command::Network(NetworkCommand::Up) => {
            let config = Config::load(&cli.config)?;
            let network = &config.network;
            net::network_up(
                network.subnet,
                network.uplink.as_deref(),
                &config.network_subnets(),
            )
        }
        Command::Network(NetworkCommand::Down) => net::network_down(),
        Command::Slot(SlotCommand::Run { slot }) => {
            log::set_category(&log::slot_category(&slot));
            let outcome = slot::run(&cli.config, &slot)?;
            // launchd and the Windows service control manager restart failed
            // exits; systemd already restarts a replaced Linux supervisor.
            return Ok(
                if cfg!(any(target_os = "macos", windows))
                    && outcome == slot::supervisor::Exit::Replaced
                {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                },
            );
        }
        Command::Slot(SlotCommand::ResetCache { slot }) => {
            let config = Config::load(&cli.config)?;
            slot::reset_cache(&config, config.find_slot(&slot)?)
        }
        Command::Slot(SlotCommand::Logs { slot, follow, last }) => {
            die_on_broken_pipe();
            let config = Config::load(&cli.config)?;
            slot::logs(&config, config.find_slot(&slot)?, follow, &last)
        }
        Command::Auth(AuthCommand::Login { registry, username }) => {
            host::login(&auth_file(&cli.config)?, &registry, &username)
        }
        Command::SshAgent(SshAgentCommand::PublicKey) => {
            let transit = ssh_agent_config(&cli.config)?.transit()?;
            println!("{}", bao_ssh_agent::public_key(&transit)?);
            Ok(())
        }
        Command::SshAgent(SshAgentCommand::Serve { socket }) => {
            let transit = Arc::new(ssh_agent_config(&cli.config)?.transit()?);
            let background = bao_ssh_agent::Background::new()?;
            let agent = bao_ssh_agent::Agent::new(transit, "ssh-agent");
            #[cfg(unix)]
            let _serving = {
                let _ = fs::remove_file(&socket);
                let listener = UnixListener::bind(&socket)
                    .with_context(|| format!("listening at {}", socket.display()))?;
                fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
                background.serve(listener, agent)?
            };
            #[cfg(windows)]
            let _serving = {
                let pipe = socket.to_string_lossy().into_owned();
                background.serve_pipe(pipe, agent)?
            };
            info!("ssh agent at {}", socket.display());
            loop {
                std::thread::park();
            }
        }
        Command::Serve { socket } => {
            log::set_category("serve");
            sandbox_cli::serve(&cli.config, socket.as_deref())
        }
        Command::Run {
            image,
            platform,
            envs,
            files,
            volumes,
            bridges,
            network,
            vcpus,
            memory_mib,
            timeout,
            no_stdio,
            socket,
            direct,
            command,
        } => {
            let mut env = IndexMap::new();
            for raw in envs {
                let (k, v) = sandbox_cli::parse_env_arg(&raw)?;
                env.insert(k, v);
            }
            let files = files
                .iter()
                .map(|raw| sandbox_cli::parse_file_arg(raw))
                .collect::<Result<Vec<_>>>()?;
            let volumes = volumes
                .iter()
                .map(|raw| sandbox_cli::parse_volume_arg(raw))
                .collect::<Result<Vec<_>>>()?;
            let bridges = bridges
                .iter()
                .map(|raw| sandbox_cli::parse_bridge_arg(raw))
                .collect::<Result<Vec<_>>>()?;
            let network: NetworkMode = sandbox_cli::parse_network_arg(&network)?;
            let request = RunRequest {
                platform: platform.map(|p| p.as_str().to_owned()),
                command: (!command.is_empty()).then_some(command),
                env,
                files,
                volumes,
                bridges,
                network,
                stdio: !no_stdio,
                vcpus,
                memory_mib,
                timeout_secs: timeout,
                ..RunRequest::new(image)
            };
            let code = sandbox_cli::run_command(&cli.config, socket.as_deref(), direct, request)?;
            return Ok(ExitCode::from(code.clamp(0, 255) as u8));
        }
        Command::Volume(VolumeCommand::List {
            socket,
            direct,
            json,
        }) => sandbox_cli::list_volumes(&cli.config, socket.as_deref(), direct, json),
        Command::Volume(VolumeCommand::Delete {
            name,
            socket,
            direct,
        }) => sandbox_cli::delete_volume(&cli.config, socket.as_deref(), direct, &name),
        Command::Sandbox(SandboxCommand::List { socket, json }) => {
            sandbox_cli::list_runs(&cli.config, socket.as_deref(), json)
        }
        Command::Sandbox(SandboxCommand::Cancel { id, force, socket }) => {
            sandbox_cli::cancel_run(&cli.config, socket.as_deref(), &id, force)
        }
        Command::Snapshot(cmd) => run_snapshot(&cli.config, cmd),
        #[cfg(unix)]
        Command::Stack(command) => {
            if command.lists() {
                die_on_broken_pipe();
            }
            return arsonist::stack::cli::run(&cli.config, command);
        }
        #[cfg(target_os = "linux")]
        Command::Mesh(command) => arsonist::mesh::cli::run(&cli.config, command),
    }
    .map(|()| ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    log::init();
    let cli = Cli::parse();
    #[cfg(windows)]
    if cli.service {
        // Slots and serve drain jobs, which system shutdown waits for.
        let waits_at_shutdown = matches!(
            cli.command,
            Command::Slot(SlotCommand::Run { .. }) | Command::Serve { .. }
        );
        return arsonist::windows::dispatcher::run(waits_at_shutdown, move || run(cli));
    }
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use arsonist::windows_kvm::uvm::{self, FinalizeLayers};

    use super::*;

    fn parse_finalize_layers(argv: &[&str]) -> Result<FinalizeLayers, clap::Error> {
        let argv = ["arsonist", "images", "finalize-layers"].iter().chain(argv);
        match Cli::try_parse_from(argv)?.command {
            Command::Images(ImagesCommand::FinalizeLayers(finalize)) => Ok(finalize),
            _ => panic!("images finalize-layers parsed as another command"),
        }
    }

    // [spec:ars:req:windows-kvm.uvm.container/test]
    // [spec:ars:req:arrowslit.images.windows-paths/test]
    #[test]
    fn uvm_prep_job_runs_finalize_layers() {
        let layers: Vec<String> = ["0123456789abcdef0123456789abcdef", "layer-001"]
            .map(String::from)
            .into();
        let job = uvm::build_uvm_prep_job(&layers, 0).unwrap();
        assert_eq!(job.command[0], uvm::ARSONIST_GUEST_EXE);
        let Command::Images(ImagesCommand::FinalizeLayers(finalize)) =
            Cli::try_parse_from(&job.command).unwrap().command
        else {
            panic!("the prep job does not run images finalize-layers");
        };
        assert_eq!(
            finalize,
            FinalizeLayers {
                dir: uvm::LAYERS_MOUNT_PATH.into(),
                layers,
            }
        );
        assert_eq!(job.volumes[0].guest_path, uvm::LAYERS_MOUNT_PATH);
    }

    // [spec:ars:req:host.operations.auth-file/test]
    #[test]
    fn only_a_missing_default_config_uses_default_auth() {
        let dir = std::env::temp_dir().join(format!("arsonist-auth-file-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let default = dir.join("config.toml");
        let fallback = Images::default().auth_file;
        assert_eq!(
            auth_file_with_default(&default, &default).unwrap(),
            fallback
        );

        let named = dir.join("named.toml");
        let err = auth_file_with_default(&named, &default).unwrap_err();
        assert!(format!("{err:#}").contains("does not exist"), "{err:#}");

        for path in [&default, &named] {
            fs::write(path, "[images]\nauth_file = 7\n").unwrap();
            assert!(auth_file_with_default(path, &default).is_err());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn finalize_layers_refuses_bad_arguments() {
        let dir = r"C:\ProgramData\arsonist\uvm-layers";
        assert_eq!(
            parse_finalize_layers(&[dir, "0123abcd", "layer-001"])
                .unwrap()
                .layers,
            ["0123abcd", "layer-001"]
        );
        for argv in [
            &[][..],
            &[dir],
            &[dir, ""],
            &[dir, "-1"],
            &[dir, "Layer-000"],
            &[dir, "1.5"],
            &[dir, r"..\layers"],
            &[dir, "layer-000", "a/b"],
        ] {
            assert!(parse_finalize_layers(argv).is_err(), "accepted {argv:?}");
        }
    }
}
