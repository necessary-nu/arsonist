//! The `mesh` command group: the host's key and the mesh itself. `mesh
//! status` reads what the running mesh reports, and `mesh check` asks it
//! to probe its peers.

use std::path::Path;

use anyhow::{Context, Result, bail};
use arsonist_mesh::control::{self, Request};
use arsonist_mesh::{check, key};
use clap::Subcommand;

use super::{run, show};
use crate::config::{Config, Mesh};

#[derive(Debug, Subcommand)]
pub enum MeshCommand {
    /// Create this host's mesh key at `[mesh] key_file`, readable only by
    /// root, and print its EndpointId. An existing key is never replaced.
    Init,
    /// Print this host's EndpointId, for the other hosts' `[mesh.hosts]`.
    Id,
    /// Run the mesh: the device arsmesh0 and the connections to the other
    /// hosts, until SIGTERM. arsonist-mesh.service runs this.
    Run,
    /// Show each peer host's connection, path, round-trip time, networks,
    /// directory and dropped packets, as the running mesh last reported
    /// them. Root only.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Have the running mesh try a connection to every other member host
    /// of NETWORK, and report for each pair whether a direct path was
    /// established, only a relay path, or why neither was. It tests this
    /// host's pairs only: run it on each member host to cover the network.
    /// Exits non-zero when a pair has no path the network may use. Root
    /// only.
    Check {
        network: String,
        #[arg(long)]
        json: bool,
    },
}

// [spec:ars:req:mesh.key]
pub fn run(config: &Path, command: MeshCommand) -> Result<()> {
    let config = Config::load(config)?;
    let mesh = config
        .mesh
        .as_ref()
        .context("the configuration has no [mesh]")?;
    match command {
        MeshCommand::Init => {
            // SAFETY: geteuid cannot fail.
            if unsafe { libc::geteuid() } != 0 {
                bail!("run `arsonist mesh init` as root: the mesh key is root's alone");
            }
            println!("{}", key::init(&mesh.key_file)?);
        }
        MeshCommand::Id => println!("{}", key::endpoint_id(&key::load(&mesh.key_file)?)),
        MeshCommand::Run => run::run(&config)?,
        MeshCommand::Status { json } => status(&config, json)?,
        MeshCommand::Check { network, json } => check(&config, mesh, &network, json)?,
    }
    Ok(())
}

// [spec:ars:req:mesh.status]
fn status(config: &Config, json: bool) -> Result<()> {
    let (status, age, directory) = show::load(&config.state_dir)?;
    if json {
        let shown = show::json(status, age, &directory);
        println!("{}", serde_json::to_string_pretty(&shown)?);
    } else {
        print!("{}", show::render(&status, age, &directory)?);
    }
    Ok(())
}

/// Asks the running mesh to probe the pairs of this host and each other
/// host the configuration's `network` lists.
// [spec:ars:req:mesh.check]
fn check(config: &Config, mesh: &Mesh, network: &str, json: bool) -> Result<()> {
    let definition = config
        .networks
        .get(network)
        .with_context(|| format!("the configuration defines no network {network}"))?;
    if definition.block(&mesh.name).is_none() {
        let hosts: Vec<&str> = definition.hosts.keys().map(String::as_str).collect();
        bail!(
            "network {network} does not list this host, {}: run `arsonist mesh check {network}` \
             on one of its hosts ({})",
            mesh.name,
            hosts.join(", ")
        );
    }
    let request = Request {
        check: network.to_string(),
        hosts: definition.hosts.keys().cloned().collect(),
    };
    let report = control::ask(&control::socket_file(&config.state_dir), &request)?;
    let (text, unusable) = check::render(&report, definition.transport);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{text}");
    }
    if unusable > 0 {
        bail!(
            "{unusable} of {} pair(s) have no path network {network} may use",
            report.pairs.len()
        );
    }
    Ok(())
}
