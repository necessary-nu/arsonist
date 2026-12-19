//! `garage-setup`: what a Garage stack's setup job does with Garage's admin
//! token, and the node key a cluster's node needs before it first starts.
//! It is built apart from arsonist, into an image of its own, so that the
//! arsonist binary never calls Garage's admin API.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

mod admin;
mod cluster;
#[cfg(test)]
mod fake;
mod keys;
mod node_key;
mod secret;
mod setup_file;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Set up this Garage node, as a Garage stack's setup job runs it at
    /// every boot.
    ///
    /// In a cluster, connect the node to the others the setup file lists,
    /// and on the first-listed node lay the cluster out when Garage has no
    /// layout. Once every partition has a write quorum, on the first-listed
    /// node or a single node, bring the file's keys and buckets to what it
    /// asks for. Changes nothing when all of that already holds. Fails
    /// before any change when this node is not in the file, when Garage's
    /// layout differs from it, or when Garage holds a key with another
    /// secret.
    Setup(SetupArgs),
    /// Make a Garage node's key in FILE unless the file exists, and print
    /// the node's ID.
    ///
    /// The setup file names the node by that ID. Never replaces a key.
    NodeKey {
        /// The node key file. Made when absent, private to its owner; read
        /// when present.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
}

#[derive(clap::Args)]
struct SetupArgs {
    /// This node's admin API, such as `http://object-store:3903`.
    #[arg(long, value_name = "URL")]
    admin_url: String,
    /// The file holding this node's admin token: a private file.
    #[arg(long, value_name = "FILE")]
    admin_token_file: PathBuf,
    /// The setup file: the cluster's nodes, if any, and the keys and
    /// buckets.
    #[arg(long = "file", value_name = "FILE")]
    setup_file: PathBuf,
    /// The port every node serves Garage's RPC on.
    #[arg(long, value_name = "PORT", default_value_t = 3901)]
    rpc_port: u16,
    /// How long to wait for a layout and for a write quorum, in seconds.
    #[arg(long, value_name = "SECS", default_value_t = 900)]
    wait_secs: u64,
}

// [spec:ars:def:garage.setup]
fn main() -> ExitCode {
    let outcome = match Cli::parse().command {
        Command::Setup(args) => setup(&args),
        Command::NodeKey { file } => node_key::node_key(&file).map(|(id, _)| format!("{id}\n")),
    };
    match outcome {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("garage-setup: {e}");
            ExitCode::FAILURE
        }
    }
}

// [spec:ars:req:garage.setup.file]
fn setup(args: &SetupArgs) -> Result<String, String> {
    let setup = setup_file::Setup::read(&args.setup_file)?;
    let token = secret::read_private(&args.admin_token_file)?;
    let admin = admin::HttpAdmin::new(&args.admin_url, &token)?;
    let timing = cluster::Timing {
        wait: Duration::from_secs(args.wait_secs),
        poll: cluster::POLL,
        redial: cluster::REDIAL,
    };
    let report = cluster::converge(&admin, &setup, args.rpc_port, timing)?;
    Ok(cluster::render(&report, &setup))
}
