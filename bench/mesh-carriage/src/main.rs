//! A benchmark prototype of the stack-network carriage (see RESULTS.md).

mod carriage;
mod cc;
mod cpu;
mod load;
mod offload;
mod report;
mod tun;
mod wg;
mod wire;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run one host's end of the iroh carriage.
    Carriage(carriage::Args),
    /// Emulate a WAN link between two network namespaces.
    Wire(wire::Args),
    /// Receive bulk TCP and UDP.
    Server(load::ServerArgs),
    /// Send bulk TCP or fixed-rate UDP and print one JSON result.
    Client(load::ClientArgs),
    /// Configure a kernel WireGuard interface.
    WgSetup {
        #[arg(long)]
        ifname: String,
        #[arg(long)]
        seed: u8,
        #[arg(long)]
        listen_port: u16,
        #[arg(long)]
        peer_seed: u8,
        #[arg(long)]
        endpoint: std::net::SocketAddrV4,
        /// ADDR/PREFIX the peer may send from and is routed to.
        #[arg(long)]
        allowed: String,
    },
    /// Summarise result lines (JSON) as Markdown tables.
    Report(report::Args),
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Carriage(a) => carriage::run(a),
        Cmd::Wire(a) => wire::run(a),
        Cmd::Server(a) => load::server(a),
        Cmd::Client(a) => load::client(a),
        Cmd::WgSetup {
            ifname,
            seed,
            listen_port,
            peer_seed,
            endpoint,
            allowed,
        } => {
            let (ip, prefix) = allowed
                .split_once('/')
                .ok_or_else(|| anyhow::anyhow!("ADDR/PREFIX"))?;
            wg::setup(
                &ifname,
                seed,
                listen_port,
                peer_seed,
                endpoint,
                (ip.parse()?, prefix.parse()?),
            )
        }
        Cmd::Report(a) => report::run(a),
    }
}
