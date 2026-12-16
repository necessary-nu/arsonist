//! What the switch does to the device and the routes for each
//! [`Action`], and how a pair is taken off WireGuard.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;

use super::pair::{Current, Pair, Setup};
use super::signals::signal;
use super::state::{Action, Direct, State, Why};
use super::{KEEPALIVE, RETRY, Switch};
use crate::mesh::liveness::Signal;
use crate::mesh::reverse_path;
use crate::mesh::wireguard::netlink::PeerConfig;
use crate::stack::networks::{wireguard_routes_down, wireguard_routes_up};
use crate::{info, warn};

impl Switch {
    // [spec:ars:req:network.wireguard]
    pub(super) fn apply(
        &self,
        peer: usize,
        pair: &mut Pair,
        before: State,
        action: Action,
        current: &Current,
        path: Result<Direct, Why>,
    ) -> Result<()> {
        match action {
            Action::None => Ok(()),
            Action::Configure(endpoint) => self.configure(peer, pair, endpoint, current, path),
            Action::Route(mtu) => {
                let setup = pair.setup.as_ref().expect("a configured pair");
                wireguard_routes_up(&setup.blocks, mtu)?;
                if let State::Confirming { endpoint, .. } = before {
                    info!(
                        "mesh: WireGuard carries {}'s blocks over {endpoint}, at MTU {mtu}",
                        self.name(peer)
                    );
                    pair.failed = None;
                }
                Ok(())
            }
            Action::Ask(nonce) => {
                signal(current, Signal::Ask(nonce));
                Ok(())
            }
            Action::Fallback(why) => {
                self.tear_down(peer, pair);
                match before {
                    State::Carrying { .. } => {
                        info!(
                            "mesh: {} is back on the iroh carriage: {why}",
                            self.name(peer)
                        )
                    }
                    _ if why == Why::NoHandshake => {
                        let retry = RETRY.as_secs();
                        self.failed(peer, pair, format!("{why}; trying again every {retry} s"))
                    }
                    _ => {}
                }
                Ok(())
            }
        }
    }

    fn configure(
        &self,
        peer: usize,
        pair: &mut Pair,
        endpoint: SocketAddr,
        current: &Current,
        path: Result<Direct, Why>,
    ) -> Result<()> {
        let (Some((link, Some(offer))), Ok(_)) = (current, path) else {
            anyhow::bail!("configuring a pair that no longer qualifies");
        };
        let setup = pair.setup.get_or_insert_with(|| Setup {
            public_key: offer.public_key,
            blocks: self.blocks(peer, link),
            link: link.clone(),
        });
        reverse_path::settle();
        self.device.set_peer(&PeerConfig {
            public_key: setup.public_key,
            endpoint,
            keepalive: KEEPALIVE,
            allowed: setup.blocks.clone(),
        })
    }

    /// Removes the pair's peer and routes, leaving the carriage alone to
    /// carry it.
    pub(super) fn tear_down(&self, peer: usize, pair: &mut Pair) {
        self.peers.carry(peer, false);
        (pair.unlisted, pair.sent, pair.owed) = (false, None, None);
        let Some(setup) = pair.setup.take() else {
            return;
        };
        let removed = wireguard_routes_down(&setup.blocks)
            .and_then(|()| self.device.remove_peer(&setup.public_key));
        if let Err(e) = removed {
            warn!(
                "mesh: taking {}'s WireGuard peer away: {e:#}",
                self.name(peer)
            );
        }
    }

    /// Takes a pair off WireGuard because the device refused what was asked
    /// of it, holds it off, and tells the peer.
    pub(super) fn give_up(
        &self,
        peer: usize,
        pair: &mut Pair,
        current: &Current,
        why: String,
        now: Instant,
    ) {
        let configured = pair.setup.is_some();
        self.tear_down(peer, pair);
        pair.state = State::HeldOff { until: now + RETRY };
        if let Some((link, _)) = current {
            pair.held_on = Arc::downgrade(link);
        }
        self.failed(peer, pair, why);
        if configured {
            signal(current, Signal::Left(RETRY));
            pair.retell.start(now);
        }
    }

    fn failed(&self, peer: usize, pair: &mut Pair, why: String) {
        if pair.failed.as_ref() != Some(&why) {
            warn!(
                "mesh: {} stays on the iroh carriage: {why}",
                self.name(peer)
            );
            pair.failed = Some(why);
        }
    }
}
