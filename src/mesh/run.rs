//! `arsonist mesh run`, which arsonist-mesh.service runs: brings up the
//! mesh's device and endpoint, keeps its connections, and carries packets
//! until it is told to stop.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arsonist_mesh::announce::States;
use arsonist_mesh::carriage::Carriage;
use arsonist_mesh::control::{self, socket_file};
use arsonist_mesh::directory::{self, Directory, directory_file};
use arsonist_mesh::endpoint::{self, Membership, Options, RelayState, relay_changes};
use arsonist_mesh::exchange::Exchange;
use arsonist_mesh::hello::{LIVENESS, WireGuard};
use arsonist_mesh::key;
use arsonist_mesh::peers::Peers;
use arsonist_mesh::reverse_path::Hold;
use arsonist_mesh::status::{PeerStatus, Reports, Status, WireGuardStatus, status_file};
use arsonist_mesh::switch::Switch;
use arsonist_mesh::table::Table;
use arsonist_mesh::transport;
use arsonist_mesh::tun::{self, Tun};
use arsonist_mesh::wireguard::{self, Device};
use iroh::{Endpoint, EndpointId, RelayUrl, SecretKey, Watcher};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use super::balance::Balance;
use super::publish::publish;
use super::registered;
use crate::config::{Config, Mesh};
use crate::stack::host::{MESH_DEVICE, check_networks_unused};
use crate::stack::{StacksLock, mtu, network, networks};
use crate::{info, net, warn};

const STATUS_INTERVAL: Duration = Duration::from_secs(1);

/// What the mesh of `config`, which must have `[mesh]`, carries.
// [spec:ars:def:mesh.addresses]
pub fn table_of(config: &Config) -> Result<Table> {
    let mesh = config
        .mesh
        .as_ref()
        .context("the host has no [mesh] to name it")?;
    Ok(Table::new(mesh, &config.networks))
}

/// The mesh's kernel WireGuard device, or why it has none.
pub type WireGuardDevice = Result<Arc<Device>, String>;

/// Creates the mesh's devices under the stacks lock, only while the stack
/// firewall is loaded (`stack network down` removes it under the same
/// lock and refuses while either device exists), after checking that no
/// network it carries is in use elsewhere on the host; then routes the
/// other hosts' blocks to the TUN device. The WireGuard device replaces
/// any a killed run left, once opening the TUN device has shown that no
/// other mesh runs, and goes when the guard returned with it is dropped;
/// a host without kernel WireGuard runs without it.
// [spec:ars:req:network.throughput]
// [spec:ars:req:network.mtu]
// [spec:ars:req:network.wireguard]
pub fn open_device(
    config: &Config,
    table: &Table,
    mtu: u32,
    wireguard: (u16, u32),
) -> Result<(Tun, WireGuardDevice, RemoveWireGuard)> {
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
    let remove = RemoveWireGuard;
    tun::bring_up(MESH_DEVICE, mtu)?;
    let (port, wg_mtu) = wireguard;
    let wg = match wireguard::missing() {
        Some(why) => {
            wireguard::remove()?;
            Err(why)
        }
        None => Device::create(port, wg_mtu)
            .map(Arc::new)
            .map_err(|e| format!("{e:#}")),
    };
    networks::mesh_routes_up(config)?;
    drop(lock);
    Ok((device, wg, remove))
}

/// Takes the WireGuard device away however the mesh ends, so that no
/// route to a peer outlives the run that made it.
pub struct RemoveWireGuard;

impl Drop for RemoveWireGuard {
    fn drop(&mut self) {
        if let Err(e) = wireguard::remove() {
            warn!("mesh: {e:#}");
        }
    }
}

/// Where WireGuard listens: the port after the mesh's, or wherever the
/// kernel picks if there is none.
pub fn wireguard_port(mesh: &Mesh) -> u16 {
    mesh.port.checked_add(1).unwrap_or(0)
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
    let table = Arc::new(table_of(config)?);
    let key = key::load(&mesh.key_file)?;
    let ids = peer_ids(&table)?;
    let uplink = net::uplink(config.network.uplink.as_deref())?;
    let uplink_mtu =
        mtu::device_mtu(&uplink).with_context(|| format!("the uplink {uplink}'s MTU"))?;
    let device_mtu = mtu::network_mtu(uplink_mtu);
    let options = endpoint_options(mesh, key, &ids, uplink_mtu)?;
    let relays: Vec<RelayUrl> = options.relays.relay_map().urls();
    let wg_mtu = wireguard::device_mtu(uplink_mtu, &options.bind);
    let wg_device = (wireguard_port(mesh), wg_mtu);
    let (device, wg, _remove_wg) = open_device(config, &table, device_mtu, wg_device)?;
    match &wg {
        Ok(d) => info!(
            "mesh: kernel WireGuard on {}, port {}, mtu {}",
            wireguard::DEVICE,
            d.port,
            d.mtu
        ),
        Err(why) => warn!(
            "mesh: no kernel WireGuard ({why}); the iroh carriage carries every pair, jumbo-frame direct paths included"
        ),
    }
    let directory = Arc::new(last_directory(config, &table));
    let balance = Balance::new(config, table.clone());
    let (local, announced) = watch::channel(None);
    let (states, told) = watch::channel(Arc::new(States::new()));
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
            .spawn_scoped(s, || publish(config, &directory))?;
        std::thread::Builder::new()
            .name("mesh-members".into())
            .spawn_scoped(s, || {
                registered::follow(&config.state_dir, &host, &blocks, &local, &directory)
            })?;
        std::thread::Builder::new()
            .name("mesh-balance".into())
            .spawn_scoped(s, || balance.follow(&directory, &states))?;
        let exchange = Exchange {
            table: table.clone(),
            directory: directory.clone(),
            local: announced,
            states: told,
        };
        runtime.block_on(serve(
            config, table, ids, relays, options, device, device_mtu, wg, exchange, &balance,
        ))
    })
}

fn wireguard_status(wg: &WireGuardDevice) -> WireGuardStatus {
    match wg {
        Ok(d) => WireGuardStatus {
            device: Some(wireguard::DEVICE),
            port: Some(d.port),
            mtu: Some(d.mtu),
            unavailable: None,
        },
        Err(why) => WireGuardStatus {
            unavailable: Some(why.clone()),
            ..Default::default()
        },
    }
}

fn status(
    table: &Table,
    id: &EndpointId,
    device_mtu: u32,
    uso: bool,
    wg: &WireGuardDevice,
    names: Reports,
) -> Status {
    Status {
        host: table.host.clone(),
        id: id.to_string(),
        device_mtu,
        uso,
        wireguard: wireguard_status(wg),
        warnings: Mutex::default(),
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
        names,
    }
}

/// Moves pairs between the carriage and WireGuard on a thread of its own,
/// stopping it however [`serve`] ends.
struct Switching(Option<(mpsc::Sender<()>, std::thread::JoinHandle<()>)>);

impl Switching {
    fn start(peers: &Arc<Peers>, wg: &WireGuardDevice) -> Result<Switching> {
        let Ok(device) = wg else {
            return Ok(Switching(None));
        };
        let switch = Switch {
            peers: peers.clone(),
            device: device.clone(),
        };
        let (stop, stopped) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("mesh-wireguard".into())
            .spawn(move || switch.follow(&stopped))?;
        Ok(Switching(Some((stop, thread))))
    }
}

impl Drop for Switching {
    fn drop(&mut self) {
        if let Some((stop, thread)) = self.0.take() {
            drop(stop);
            let _ = thread.join();
        }
    }
}

/// Logs each listed relay's connection, and why attempts to connect fail,
/// as they change, until the endpoint closes.
// [spec:ars:req:mesh.relays+2]
async fn log_relays(ep: Endpoint) {
    let mut relays = ep.home_relay_status();
    let mut logged = BTreeMap::new();
    loop {
        let now = relays.get().into_iter().filter_map(|r| {
            let state = if r.is_connected() {
                RelayState::Connected
            } else {
                RelayState::Failed(format!("{:#}", r.last_error()?))
            };
            Some((r.url().to_string(), state))
        });
        for (warning, line) in relay_changes(&mut logged, now) {
            if warning {
                warn!("{line}");
            } else {
                info!("{line}");
            }
        }
        tokio::select! {
            changed = relays.updated() => if changed.is_err() { return },
            _ = ep.closed() => return,
        }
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
    wg: WireGuardDevice,
    exchange: Exchange,
    balance: &Balance,
) -> Result<()> {
    let ep = endpoint::bind(options).await?;
    let names = balance.reports.clone();
    let status = Arc::new(status(&table, &ep.id(), device_mtu, device.uso, &wg, names));
    info!(
        "mesh: {} ({}) on {:?}, {MESH_DEVICE} mtu {device_mtu}{}",
        table.host,
        ep.id(),
        ep.bound_sockets(),
        if device.uso { ", USO" } else { "" }
    );
    let carriage = Arc::new(Carriage {
        table: table.clone(),
        links: balance.links.clone(),
        tally: status.tally.clone(),
        peers: status.peers.iter().map(|p| p.tally.clone()).collect(),
    });
    let tx_device = device.try_clone()?;
    let offer = wg.as_ref().ok().map(|d| WireGuard {
        public_key: d.public_key,
        port: d.port,
        liveness: LIVENESS,
    });
    let peers = Peers::new(
        table,
        ep.clone(),
        random_boot(),
        offer,
        ids,
        relays,
        carriage.clone(),
        device,
        status.clone(),
        exchange,
    );
    peers.start();
    tokio::spawn(log_relays(ep.clone()));
    let _switching = Switching::start(&peers, &wg)?;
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
    let mut reverse_path = Hold::new(wg.is_ok());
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
                *status.warnings.lock().expect("status lock") =
                    reverse_path.check().into_iter().collect();
                if let Err(e) = status.write(&path) {
                    warn!("mesh: {e:#}");
                }
            }
        }
    };
    info!("mesh: stopping");
    // Peers hear of it at once, leave WireGuard and answer their units with
    // unreachables, rather than after their idle timeout.
    ep.close().await;
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&socket);
    outcome
}
