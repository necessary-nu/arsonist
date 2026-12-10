//! The `mesh` command group: the host's key and the mesh itself. `mesh
//! status` and `mesh check` read what a running mesh reports.

use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::Subcommand;

use super::{key, run};
use crate::config::Config;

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
    }
    Ok(())
}
