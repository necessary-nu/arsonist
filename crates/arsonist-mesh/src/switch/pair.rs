//! What the switch keeps for each pair, and what it reads of the pair
//! each look: the peer's connection, whether the path qualifies, and what
//! the device says of the peer.

use std::sync::{Arc, Weak};
use std::time::Instant;

use super::state::{Direct, Heard, State, Why};
use super::{JUMBO, Switch};
use crate::mesh::directory;
use crate::mesh::hello::WireGuard;
use crate::mesh::link::IrohLink;
use crate::mesh::liveness::{Owed, Retell};
use crate::mesh::wireguard::netlink;
use crate::mesh::wireguard::{DEVICE, route_mtu};
use arsonist_base::net::Subnet;
use arsonist_base::{info, warn};

/// What the device holds for a pair.
pub(super) struct Setup {
    pub(super) public_key: [u8; 32],
    pub(super) blocks: Vec<Subnet>,
    /// The connection the key came on.
    pub(super) link: Arc<IrohLink>,
}

pub(super) struct Pair {
    pub(super) state: State,
    pub(super) setup: Option<Setup>,
    /// The connection WireGuard failed the pair on, while it is held off.
    pub(super) held_on: Weak<IrohLink>,
    /// What was last logged of the pair failing WireGuard, so that the
    /// same failure on each retry is not logged again.
    pub(super) failed: Option<String>,
    /// Whether the device's last reading left the pair's peer out, so that
    /// a peer that stays out is logged once.
    pub(super) unlisted: bool,
    /// When this host last answered the peer's request to prove the path,
    /// and last left WireGuard because the peer said it had.
    pub(super) answered_at: Option<Instant>,
    pub(super) left_at: Option<Instant>,
    /// What WireGuard had sent the peer as of the last look, and the
    /// answer to its request that waits for WireGuard to send more.
    pub(super) sent: Option<u64>,
    pub(super) owed: Option<Owed>,
    /// The repeats of the `Left` this host sent when it left WireGuard.
    pub(super) retell: Retell,
}

impl Pair {
    pub(super) fn new() -> Pair {
        Pair {
            state: State::Carriage,
            setup: None,
            held_on: Weak::new(),
            failed: None,
            unlisted: false,
            answered_at: None,
            left_at: None,
            sent: None,
            owed: None,
            retell: Retell::default(),
        }
    }
}

/// A peer's connection, and its WireGuard if it has one.
pub(super) type Current = Option<(Arc<IrohLink>, Option<WireGuard>)>;

impl Switch {
    /// What `device` says of the pair's peer, if the pair has one and
    /// `device` lists it. A reading that does not list it is logged, once
    /// until one lists it again.
    // [spec:ars:req:network.wireguard]
    pub(super) fn heard(
        &self,
        peer: usize,
        pair: &mut Pair,
        device: Option<&netlink::Device>,
    ) -> Option<Heard> {
        let key = pair.setup.as_ref()?.public_key;
        let device = device?;
        let listed = device.peers.iter().find(|p| p.public_key == key);
        if listed.is_none() != pair.unlisted {
            pair.unlisted = listed.is_none();
            let (name, n) = (self.name(peer), device.peers.len());
            match listed {
                None => {
                    warn!("mesh: {DEVICE} does not list {name}'s WireGuard peer, among its {n}")
                }
                Some(_) => info!("mesh: {DEVICE} lists {name}'s WireGuard peer again"),
            }
        }
        listed.map(heard_of)
    }

    /// Ends what the device holds for a pair whose connection closed, or
    /// whose peer came back with another key; keeps it for a new
    /// connection of the same run. A pair held off on one connection is
    /// tried again at once on the next, which may have found another path.
    pub(super) fn follow_connection(&self, peer: usize, pair: &mut Pair, current: &Current) {
        if let (State::HeldOff { .. }, Some((link, _))) = (pair.state, current)
            && !std::ptr::eq(pair.held_on.as_ptr(), Arc::as_ptr(link))
        {
            pair.state = State::Carriage;
        }
        let Some(setup) = &mut pair.setup else {
            return;
        };
        let why = match current {
            None => Why::Gone,
            Some((_, offer)) if offer.map(|o| o.public_key) != Some(setup.public_key) => {
                Why::Restarted
            }
            Some((link, _)) => {
                setup.link = link.clone();
                return;
            }
        };
        if matches!(pair.state, State::Carrying { .. }) {
            info!(
                "mesh: {} is back on the iroh carriage: {why}",
                self.name(peer)
            );
        }
        self.tear_down(peer, pair);
        pair.state = State::Carriage;
    }

    /// Whether WireGuard may carry the pair with `peer`, given every
    /// peer's connection.
    // [spec:ars:req:network.wireguard]
    pub(super) fn eligible(&self, peer: usize, current: &[Current]) -> Result<Direct, Why> {
        let (link, offer) = current[peer].as_ref().ok_or(Why::Gone)?;
        let offer = offer.ok_or(Why::NoWireGuard)?;
        let others = current
            .iter()
            .enumerate()
            .filter(|(p, _)| *p != peer)
            .filter_map(|(_, c)| c.as_ref()?.1);
        let shared = offer.public_key == self.device.public_key
            || others.into_iter().any(|o| o.public_key == offer.public_key);
        if shared {
            return Err(Why::SharedKey);
        }
        if self.blocks(peer, link).is_empty() {
            return Err(Why::NoNetworks);
        }
        let (addr, payload) = link.direct_path().ok_or(Why::NotDirect)?;
        if payload <= JUMBO {
            return Err(Why::Narrow(payload));
        }
        let mut endpoint = addr;
        endpoint.set_port(offer.port);
        Ok(Direct {
            endpoint,
            mtu: route_mtu(self.device.mtu, payload),
        })
    }

    /// The peer's blocks in the networks the two carry: its allowed
    /// addresses, and what is routed to it.
    pub(super) fn blocks(&self, peer: usize, link: &IrohLink) -> Vec<Subnet> {
        directory::blocks(&self.peers.table, peer, link.carried())
            .into_values()
            .collect()
    }
}

/// What `device` says WireGuard has sent the pair's peer, if it lists it.
pub(super) fn sent_to(pair: &Pair, device: Option<&netlink::Device>) -> Option<u64> {
    let key = pair.setup.as_ref()?.public_key;
    let peer = device?.peers.iter().find(|p| p.public_key == key)?;
    Some(peer.tx_bytes)
}

fn heard_of(peer: &netlink::Peer) -> Heard {
    Heard {
        rx_bytes: peer.rx_bytes,
        tx_bytes: peer.tx_bytes,
        last_handshake: peer.last_handshake,
    }
}
