use std::fs::{self, File};
use std::io::{self, BufWriter};
use std::os::unix::fs::PermissionsExt;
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
}

#[derive(Subcommand)]
enum ImagesCommand {
    /// Convert new releases of the kernel and the pools' images.
    Update,
    /// Pull and convert one OCI image (for on-demand sandboxes outside pools).
    Pull { image: String },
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
    // SAFETY: setting a signal disposition before any threads exist.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        Command::MacosGuest { interface } => arsonist::apple::guest::run(&interface),
        Command::Setup => host::setup(&cli.config),
        Command::Install { print } => host::install(&Config::load(&cli.config)?, print),
        Command::Status => {
            die_on_broken_pipe();
            host::status(&Config::load(&cli.config)?)
        }
        Command::Images(ImagesCommand::Update) => {
            log::set_category("images");
            images::update_all(&Config::load(&cli.config)?)
        }
        Command::Images(ImagesCommand::Pull { image }) => {
            log::set_category("images");
            images::pull_one(&Config::load(&cli.config)?, &image)?;
            Ok(())
        }
        Command::Images(ImagesCommand::Export {
            image,
            platform,
            output,
        }) => {
            die_on_broken_pipe();
            let auth = auth_file(&cli.config);
            match output {
                Some(path) => {
                    images::export(&auth, &image, platform, BufWriter::new(File::create(path)?))
                }
                None => {
                    images::export(&auth, &image, platform, BufWriter::new(io::stdout().lock()))
                }
            }
        }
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
            let _ = fs::remove_file(&socket);
            let listener = UnixListener::bind(&socket)
                .with_context(|| format!("listening at {}", socket.display()))?;
            fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
            let agent = bao_ssh_agent::Agent::new(transit, "ssh-agent");
            let _serving = background.serve(listener, agent)?;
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
