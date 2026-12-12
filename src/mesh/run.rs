//! `arsonist mesh run`, which arsonist-mesh.service runs: brings up the
//! mesh's device and endpoint, keeps its connections, and carries packets
//! until it is told to stop.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::{EndpointId, RelayUrl, SecretKey};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use super::carriage::Carriage;
use super::control::{self, socket_file};
use super::directory::{self, Directory, directory_file};
use super::endpoint::{self, Membership, Options};
use super::exchange::Exchange;
use super::key;
use super::link::Links;
use super::peers::Peers;
use super::registered;
use super::status::{PeerStatus, Status, status_file};
use super::table::Table;
use super::transport;
use super::tun::{self, Tun};
use crate::config::{Config, Mesh};
use crate::stack::host::{MESH_DEVICE, check_networks_unused};
use crate::stack::{StacksLock, mtu, network, networks};
use crate::{info, net, warn};

const STATUS_INTERVAL: Duration = Duration::from_secs(1);

/// Creates the mesh's device under the stacks lock, only while the stack
/// firewall is loaded (`stack network down` removes it under the same
/// lock and refuses while the device exists), after checking that no
/// network it carries is in use elsewhere on the host; then routes the
/// other hosts' blocks to it.
// [spec:ars:req:network.throughput]
// [spec:ars:req:network.mtu]
pub fn open_device(config: &Config, table: &Table, mtu: u32) -> Result<Tun> {
    let lock = StacksLock::acquire(&config.state_dir)?;
    if !network::table_present()? {
        bail!("the stack firewall is not loaded; `arsonist stack network up` loads it");
    }
    let subnets: Vec<_> = table
        .networks
        .iter()
        .map(|n| (format!("networks.{}.subnet", n.name), n.subnet))
        .collect();
    check_networks_unused(&subnets)?;
    let device = Tun::open(MESH_DEVICE)?;
    tun::bring_up(MESH_DEVICE, mtu)?;
    networks::mesh_routes_up(config)?;
    drop(lock);
    Ok(device)
}

fn random_boot() -> u64 {
    let mut bytes = [0u8; 8];
    // SAFETY: `bytes` is valid for its length.
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    assert_eq!(n, 8, "getrandom");
    u64::from_ne_bytes(bytes)
}

fn peer_ids(table: &Table) -> Result<Vec<EndpointId>> {
    table
        .peers
        .iter()
        .map(|p| {
            EndpointId::from_bytes(p.id.as_bytes())
                .with_context(|| format!("mesh.hosts.{}: {} is not an Ed25519 key", p.name, p.id))
        })
        .collect()
}

// [spec:ars:req:network.datagrams]
fn endpoint_options(
    mesh: &Mesh,
    key: SecretKey,
    ids: &[EndpointId],
    uplink_mtu: u32,
) -> Result<Options> {
    let mut bind = vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, mesh.port))];
    if net::host_has_ipv6() {
        bind.push(SocketAddr::from((Ipv6Addr::UNSPECIFIED, mesh.port)));
    }
    let relay_tls = match &mesh.relay_ca {
        Some(path) => {
            let pem = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            Some(endpoint::relay_tls(&pem, path)?)
        }
        None => None,
    };
    Ok(Options {
        key,
        max_udp_payload: transport::max_udp_payload(uplink_mtu, &bind),
        bind,
        relays: endpoint::relay_mode(&mesh.relays)?,
        relay_tls,
        members: Membership::new(ids.to_vec()),
        transport: transport::config(uplink_mtu, true),
    })
}

/// The directory as the last run left it, less what the configuration
/// does not allow.
// [spec:ars:req:network.directory]
fn last_directory(config: &Config, table: &Arc<Table>) -> Directory {
    let saved = directory::load(&directory_file(&config.state_dir)).unwrap_or_else(|e| {
        warn!("mesh: {e:#}; starting from an empty directory");
        directory::Saved::new()
    });
    let (saved, dropped) = directory::prune(table, saved);
    for why in dropped {
        warn!("mesh: dropped from the directory: {why}");
    }
    let count: usize = directory::remote_members(&saved)
        .values()
        .map(|m| m.len())
        .sum();
    info!("mesh: the directory holds {count} member(s) of other hosts from its last run");
    Directory::new(table.clone(), saved)
}

/// Stops the directory's threads however the mesh ends, so that the scope
/// they run in can end.
struct StopDirectory<'a>(&'a Directory);

impl Drop for StopDirectory<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Runs the mesh for `config` until SIGTERM or SIGINT.
// [spec:ars:req:mesh.key]
pub fn run(config: &Config) -> Result<()> {
    let mesh = config.mesh.as_ref().context("the host has no [mesh]")?;
    let table = Arc::new(Table::new(config)?);
    let key = key::load(&mesh.key_file)?;
    let ids = peer_ids(&table)?;
    let uplink = net::uplink(config.network.uplink.as_deref())?;
    let uplink_mtu =
        mtu::device_mtu(&uplink).with_context(|| format!("the uplink {uplink}'s MTU"))?;
    let device_mtu = mtu::network_mtu(uplink_mtu);
    let options = endpoint_options(mesh, key, &ids, uplink_mtu)?;
    let relays: Vec<RelayUrl> = options.relays.relay_map().urls();
    let device = open_device(config, &table, device_mtu)?;
    let directory = Arc::new(last_directory(config, &table));
    let (local, announced) = watch::channel(None);
    let (host, blocks) = (table.host.clone(), config.network_blocks());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("mesh")
        .enable_all()
        .build()?;
    std::thread::scope(|s| {
        let _stop = StopDirectory(&directory);
        std::thread::Builder::new()
            .name("mesh-directory".into())
            .spawn_scoped(s, || directory::publish(config, &directory))?;
        std::thread::Builder::new()
            .name("mesh-members".into())
            .spawn_scoped(s, || {
                registered::follow(&config.state_dir, &host, &blocks, &local, &directory)
            })?;
        let exchange = Exchange {
            table: table.clone(),
            directory: directory.clone(),
            local: announced,
        };
        runtime.block_on(serve(
            config, table, ids, relays, options, device, device_mtu, exchange,
        ))
    })
}

fn status(table: &Table, id: &EndpointId, device_mtu: u32, uso: bool) -> Status {
    Status {
        host: table.host.clone(),
        id: id.to_string(),
        device_mtu,
        uso,
        tally: Arc::default(),
        peers: table
            .peers
            .iter()
            .map(|p| PeerStatus {
                name: p.name.clone(),
                id: p.id.to_string(),
                tally: Arc::default(),
                connection: Mutex::default(),
            })
            .collect(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    config: &Config,
    table: Arc<Table>,
    ids: Vec<EndpointId>,
    relays: Vec<RelayUrl>,
    options: Options,
    device: Tun,
    device_mtu: u32,
    exchange: Exchange,
) -> Result<()> {
    let ep = endpoint::bind(options).await?;
    let status = Arc::new(status(&table, &ep.id(), device_mtu, device.uso));
    info!(
        "mesh: {} ({}) on {:?}, {MESH_DEVICE} mtu {device_mtu}{}",
        table.host,
        ep.id(),
        ep.bound_sockets(),
        if device.uso { ", USO" } else { "" }
    );
    let carriage = Arc::new(Carriage {
        table: table.clone(),
        links: Arc::new(Links::new(ids.len())),
        tally: status.tally.clone(),
        peers: status.peers.iter().map(|p| p.tally.clone()).collect(),
    });
    let tx_device = device.try_clone()?;
    let peers = Peers::new(
        table,
        ep.clone(),
        random_boot(),
        ids,
        relays,
        carriage.clone(),
        device,
        status.clone(),
        exchange,
    );
    peers.start();
    let socket = socket_file(&config.state_dir);
    match control::bind(&socket) {
        Ok(listener) => drop(tokio::spawn(control::serve(listener, peers.clone()))),
        Err(e) => warn!("mesh: {e:#}; `arsonist mesh check` cannot reach this mesh"),
    }
    let (stopped, mut sender_stopped) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("mesh-tx".into())
        .spawn(move || {
            let _ = stopped.send(carriage.send_loop(tx_device));
        })?;
    let path = status_file(&config.state_dir);
    let mut tick = tokio::time::interval(STATUS_INTERVAL);
    let (mut term, mut int) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    );
    let outcome = loop {
        tokio::select! {
            _ = term.recv() => break Ok(()),
            _ = int.recv() => break Ok(()),
            ended = &mut sender_stopped => break match ended {
                Ok(Err(e)) => Err(e.context(format!("reading {MESH_DEVICE}"))),
                _ => Err(anyhow::anyhow!("the mesh's sender stopped")),
            },
            _ = tick.tick() => {
                if let Err(e) = status.write(&path) {
                    warn!("mesh: {e:#}");
                }
            }
        }
    };
    info!("mesh: stopping");
    // Peers hear of it at once and answer their units with unreachables,
    // rather than after their idle timeout.
    ep.close().await;
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&socket);
    outcome
}
