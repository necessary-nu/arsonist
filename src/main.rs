#[cfg(unix)]
use std::fs;
use std::fs::File;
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

/// Single-use VMs, booted from OCI images.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(long, global = true, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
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
    Setup,
    /// Run exactly the configured slots: systemd units on Linux, launchd
    /// daemons on macOS.
    Install {
        /// Print the definitions instead.
        #[arg(long)]
        print: bool,
    },
    /// The converted images, and each slot's state.
    Status,
    #[command(subcommand)]
    Images(ImagesCommand),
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
    Stack(StackCommand),
}

#[derive(Subcommand)]
enum ImagesCommand {
    /// Convert new releases of the kernel and the pools' images.
    Update,
    /// Pull and convert one OCI image (for on-demand sandboxes outside pools).
    Pull { image: String },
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

#[cfg(unix)]
#[derive(Subcommand)]
enum StackCommand {
    /// The stack firewall, which every unit needs before it boots.
    #[command(subcommand)]
    Network(StackNetworkCommand),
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
}

#[cfg(unix)]
#[derive(Subcommand)]
enum StackNetworkCommand {
    /// Load the stack firewall for every registered unit and enable
    /// forwarding.
    Up,
    /// Remove the stack firewall; refused while any unit's tap exists.
    Down,
}

#[cfg(unix)]
#[derive(Subcommand)]
enum StackVolumeCommand {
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
}

#[cfg(unix)]
fn run_stack(config_path: &Path, command: StackCommand) -> Result<ExitCode> {
    use arsonist::stack::network;
    match command {
        StackCommand::Network(StackNetworkCommand::Up) => network::up(&Config::load(config_path)?),
        StackCommand::Network(StackNetworkCommand::Down) => {
            network::down(&Config::load(config_path)?)
        }
        StackCommand::Volume(command) => run_stack_volume(config_path, command),
        // [spec:ars:req:stack.lifecycle]
        #[cfg(target_os = "linux")]
        StackCommand::Run { unit } => {
            let code = arsonist::stack::supervisor::run(config_path, &unit)?;
            return Ok(ExitCode::from(code));
        }
    }
    .map(|()| ExitCode::SUCCESS)
}

// [spec:ars:req:stack.volumes.transfer]
#[cfg(unix)]
fn run_stack_volume(config_path: &Path, command: StackVolumeCommand) -> Result<()> {
    use arsonist::stack::{Endpoint, StackVolumes};
    use std::os::fd::AsFd;
    let state_dir = Config::load(config_path)?.state_dir;
    match command {
        StackVolumeCommand::Ls { stack } => {
            die_on_broken_pipe();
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
                anyhow::bail!("stack {stack} has no volume {volume}");
            }
            Ok(())
        }
    }
}

#[cfg(unix)]
fn size(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MiB", bytes >> 20)
    }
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

fn auth_file(config_path: &Path) -> PathBuf {
    Config::load(config_path)
        .map(|c| c.images.auth_file)
        .unwrap_or_else(|_| Images::default().auth_file)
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

fn run_images(config_path: &Path, command: ImagesCommand) -> Result<()> {
    match command {
        ImagesCommand::Update => {
            log::set_category("images");
            images::update_all(&Config::load(config_path)?)
        }
        ImagesCommand::Pull { image } => {
            log::set_category("images");
            images::pull_one(&Config::load(config_path)?, &image)?;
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
            let auth = auth_file(config_path);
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
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        Command::MacosGuest { interface } => arsonist::apple::guest::run(&interface),
        #[cfg(windows)]
        Command::WindowsGuest => arsonist::windows::guest::run(),
        Command::Setup => host::setup(&cli.config),
        Command::Install { print } => host::install(&Config::load(&cli.config)?, print),
        Command::Status => {
            die_on_broken_pipe();
            host::status(&Config::load(&cli.config)?)
        }
        Command::Images(command) => run_images(&cli.config, command),
        Command::Network(NetworkCommand::Up) => {
            let network = Config::load(&cli.config)?.network;
            net::network_up(network.subnet, network.uplink.as_deref())
        }
        Command::Network(NetworkCommand::Down) => net::network_down(),
        Command::Slot(SlotCommand::Run { slot }) => {
            log::set_category(&log::slot_category(&slot));
            let outcome = slot::run(&cli.config, &slot)?;
            // launchd restarts failed exits; systemd already restarts a replaced Linux supervisor.
            return Ok(
                if cfg!(target_os = "macos") && outcome == slot::supervisor::Exit::Replaced {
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
            host::login(&auth_file(&cli.config), &registry, &username)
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
                image,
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
        Command::Stack(command) => return run_stack(&cli.config, command),
    }
    .map(|()| ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        arsonist::guest::main();
    }
    log::init();
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}
