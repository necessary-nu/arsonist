//! Which pairs of hosts kernel WireGuard carries. A pair moves into
//! WireGuard when both hosts have it and their iroh connection's selected
//! path is direct and carries UDP payloads larger than 1472 bytes, once a
//! handshake shows WireGuard gets through; it returns to the iroh carriage
//! at once when the path stops qualifying, when WireGuard stops completing
//! its exchanges, and when the peer says it left. iroh stays the control
//! plane: the public keys and ports come in the hello, the endpoint is the
//! peer's address on the selected path, and the two tell each other what
//! [`super::liveness`] describes.
//!
//! Each pair's blocks are routed to `arswg0`, ahead of the routes to
//! `arsmesh0`, while WireGuard carries the pair. The two hosts move their
//! routes independently, so while a pair switches one host may send over
//! WireGuard while the other still sends over the carriage; the firewall
//! passes a peer's packets on either device.

use std::fmt;
use std::net::SocketAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::Result;

use super::directory;
use super::hello::WireGuard;
use super::link::IrohLink;
use super::liveness::{
    ANSWER_EVERY, CHATTER, Due, MISSES, Owed, Probe, RECENT, Retell, Signal, Step, answers_every,
};
use super::peers::Peers;
use super::reverse_path;
use super::wireguard::netlink::{self, PeerConfig};
use super::wireguard::{
    DEVICE, Device, KEEPALIVE_TIMEOUT, REKEY_AFTER_TIME, REKEY_TIMEOUT, route_mtu,
};
use crate::net::Subnet;
use crate::stack::networks::{wireguard_routes_down, wireguard_routes_up};
use crate::{info, warn};

/// The largest UDP payload a 1500-byte IPv4 path carries. A path must
/// carry more for WireGuard to carry the pair.
pub const JUMBO: u16 = 1472;

/// Seconds after which WireGuard sends the peer a keepalive, when nothing
/// authenticated has crossed in either direction meanwhile. What arrives
/// from the peer counts too, so a peer that keeps receiving from this
/// host, keepalives included, may send none (see [`SILENCE`]).
pub const KEEPALIVE: u16 = 1;

/// How long a newly configured peer has to complete a first handshake:
/// WireGuard's first attempt and one retransmission, [`REKEY_TIMEOUT`]
/// later. The two hosts configure each other independently, each as soon
/// as its own MTU discovery passes [`JUMBO`]; the one that is later sends
/// the initiation that completes it.
pub const CONFIRM: Duration = Duration::from_secs(2 * REKEY_TIMEOUT.as_secs());

/// How long WireGuard may go without delivering anything from the peer
/// before the pair returns to the carriage. A working peer that receives
/// data from this host and has none to send back sends no keepalive (see
/// [`KEEPALIVE`]) until [`KEEPALIVE_TIMEOUT`] has passed; this waits
/// [`REKEY_TIMEOUT`] longer, as WireGuard itself does for an answer to data
/// it sent before it starts a new handshake.
pub const SILENCE: Duration =
    Duration::from_secs(KEEPALIVE_TIMEOUT.as_secs() + REKEY_TIMEOUT.as_secs());

/// How old the last completed handshake may get before the pair returns
/// to the carriage. The session's initiator starts a new one on its first
/// send after [`REKEY_AFTER_TIME`], which, while it only receives, is its
/// passive keepalive, up to [`KEEPALIVE_TIMEOUT`] later. This allows that
/// wait, the attempt and one retransmission, each up to a third of a
/// second late, so that a pair goes back only once two in a row have
/// failed.
pub const STALE: Duration = Duration::from_secs(
    REKEY_AFTER_TIME.as_secs() + KEEPALIVE_TIMEOUT.as_secs() + 2 * REKEY_TIMEOUT.as_secs() + 1,
);

/// How long a pair stays on the carriage after WireGuard failed it before
/// it is tried again. Routes do not move until a handshake completes, so
/// a try that fails costs the carriage nothing.
pub const RETRY: Duration = Duration::from_secs(30);

/// How much later than its peer the host with the greater WireGuard key
/// sets a pair up. Two hosts that set each other up at the same instant
/// send initiations that cross: each answers the other's, and drops the
/// answer to its own, its handshake having moved on, and WireGuard's
/// retransmissions often cross again. With both peers added at once on a
/// veth, 7 of 12 handshakes completed within [`CONFIRM`], against all in
/// 10 ms with one added first; and hosts that leave WireGuard together
/// try again together.
pub const STAGGER: Duration = Duration::from_secs(1);

/// How often the pairs are looked at.
const TICK: Duration = Duration::from_millis(100);

/// How often, between looks, the peers' requests to prove the path are
/// answered. The asking host allows the keepalive a while after the answer
/// comes, from its own looks, so an answer that waited for this host's
/// next look would add up to a look to each request.
const ANSWER_TICK: Duration = Duration::from_millis(20);

/// Why a pair is on the carriage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Gone,
    NoWireGuard,
    SharedKey,
    NoNetworks,
    NotDirect,
    Narrow(u16),
    Restarted,
    NoHandshake,
    Silent,
    Unlisted,
    Stale,
    Unproven,
    Left,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Why::Gone => f.write_str("the connection closed"),
            Why::NoWireGuard => f.write_str("it has no kernel WireGuard"),
            Why::SharedKey => f.write_str("its WireGuard key is another host's"),
            Why::NoNetworks => f.write_str("the two hosts carry no network"),
            Why::NotDirect => f.write_str("the path is no longer direct"),
            Why::Narrow(n) => write!(f, "the path carries UDP payloads of only {n} bytes"),
            Why::Restarted => f.write_str("its mesh restarted"),
            Why::NoHandshake => write!(
                f,
                "no WireGuard handshake completed within {} s",
                CONFIRM.as_secs()
            ),
            Why::Silent => write!(
                f,
                "nothing came from it over WireGuard for {} s",
                SILENCE.as_secs()
            ),
            Why::Unlisted => write!(
                f,
                "{DEVICE} has not listed it as a peer for {} s",
                SILENCE.as_secs()
            ),
            Why::Stale => write!(
                f,
                "its last WireGuard handshake is over {} s old",
                STALE.as_secs()
            ),
            Why::Unproven => write!(
                f,
                "nothing came over WireGuard when it was asked to send, {MISSES} times in a row"
            ),
            Why::Left => f.write_str("it left WireGuard"),
        }
    }
}

/// A pair WireGuard may carry: where the peer's device listens, and the
/// MTU of the routes to its blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Direct {
    pub endpoint: SocketAddr,
    pub mtu: u32,
}

/// What the device last said of the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heard {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake: Option<Duration>,
}

/// What the peer told this host over iroh: in its hello, and since the
/// last look.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Told {
    /// The version of [`super::liveness`]'s signals it takes: a peer of an
    /// older version takes none (0), and is never asked.
    pub liveness: u32,
    /// Whether its WireGuard key is less than this host's, so that this
    /// host sets the pair up [`STAGGER`] after it.
    pub later: bool,
    /// The nonce of a request it said it answered, and when that came.
    pub proven: Option<(u32, Instant)>,
    /// That it left WireGuard, and how long to hold the pair off for.
    pub left: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The carriage alone carries the pair.
    Carriage,
    /// The pair qualifies, and this host leaves its peer to set it up
    /// first, until then.
    Waiting { until: Instant },
    /// The peer is configured on the device, and no handshake has
    /// completed yet.
    Confirming {
        since: Instant,
        endpoint: SocketAddr,
    },
    /// WireGuard carries the pair.
    Carrying {
        endpoint: SocketAddr,
        mtu: u32,
        heard: Heard,
        /// When the peer was last heard from, when its last handshake was
        /// first seen, and when the device last listed it, by this host's
        /// monotonic clock.
        heard_at: Instant,
        handshake_at: Instant,
        listed_at: Instant,
        /// When data last crossed either way: more than [`CHATTER`] bytes
        /// in one look.
        moved_at: Option<Instant>,
        probe: Probe,
    },
    /// WireGuard failed the pair; it is not tried again until then.
    HeldOff { until: Instant },
}

/// What to do to the device and the routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    /// Configure the peer with this endpoint, or move it there.
    Configure(SocketAddr),
    /// Route the peer's blocks to `arswg0`, ahead of `arsmesh0`, at this
    /// MTU: from `Confirming`, the switch.
    Route(u32),
    /// Remove the peer and its routes: the pair is on the carriage alone.
    Fallback(Why),
    /// Ask the peer to prove the WireGuard path, with this nonce.
    Ask(u32),
}

/// The pair's next state, given whether WireGuard may carry it (`path`),
/// what the device says of its peer (`heard`: none while the peer is not
/// configured, or the device was not read or did not list it), and what
/// the peer said over iroh (`told`), which never moves a pair into
/// WireGuard.
// [spec:ars:req:network.wireguard]
pub fn next(
    state: State,
    path: Result<Direct, Why>,
    heard: Option<Heard>,
    told: Told,
    now: Instant,
) -> (State, Action) {
    let held = State::HeldOff { until: now + RETRY };
    match state {
        State::HeldOff { until } if now < until => (state, Action::None),
        State::HeldOff { .. } => (State::Carriage, Action::None),
        State::Carriage | State::Waiting { .. } => match path {
            Ok(_) if told.later && state == State::Carriage => (
                State::Waiting {
                    until: now + STAGGER,
                },
                Action::None,
            ),
            Ok(_) if matches!(state, State::Waiting { until } if now < until) => {
                (state, Action::None)
            }
            Ok(d) => (
                State::Confirming {
                    since: now,
                    endpoint: d.endpoint,
                },
                Action::Configure(d.endpoint),
            ),
            Err(_) => (State::Carriage, Action::None),
        },
        State::Confirming { .. } if told.left.is_some() && path.is_ok() => {
            (left(told, now), Action::Fallback(Why::Left))
        }
        State::Confirming { since, endpoint } => match path {
            Err(why) => (State::Carriage, Action::Fallback(why)),
            Ok(d) if d.endpoint != endpoint => (
                State::Confirming {
                    since,
                    endpoint: d.endpoint,
                },
                Action::Configure(d.endpoint),
            ),
            Ok(d) => match heard {
                Some(heard) if heard.last_handshake.is_some() => (
                    State::Carrying {
                        endpoint,
                        mtu: d.mtu,
                        heard,
                        heard_at: now,
                        handshake_at: now,
                        listed_at: now,
                        moved_at: None,
                        probe: Probe::default(),
                    },
                    Action::Route(d.mtu),
                ),
                _ if now >= since + CONFIRM => (held, Action::Fallback(Why::NoHandshake)),
                _ => (state, Action::None),
            },
        },
        State::Carrying {
            endpoint,
            mtu,
            heard: last,
            heard_at,
            handshake_at,
            listed_at,
            moved_at,
            mut probe,
        } => {
            let d = match path {
                Ok(d) => d,
                Err(why) => return (State::Carriage, Action::Fallback(why)),
            };
            if told.left.is_some() {
                return (left(told, now), Action::Fallback(Why::Left));
            }
            // No reading, or one that does not list the peer, decides
            // nothing until that has gone on for SILENCE: the counters only
            // grow, so the next reading that lists it shows whether
            // anything came meanwhile.
            let listed = heard.is_some();
            if !listed && now >= listed_at + SILENCE {
                return (held, Action::Fallback(Why::Unlisted));
            }
            let heard = heard.unwrap_or(last);
            let renewed = |changed: bool, at| if changed { now } else { at };
            let heard_at = renewed(heard.rx_bytes != last.rx_bytes, heard_at);
            let handshake_at = renewed(heard.last_handshake != last.last_handshake, handshake_at);
            let listed_at = renewed(listed, listed_at);
            let data = |new: u64, old: u64| new.saturating_sub(old) > CHATTER;
            let moved = data(heard.rx_bytes, last.rx_bytes) || data(heard.tx_bytes, last.tx_bytes);
            let moved_at = if moved { Some(now) } else { moved_at };
            if listed && now >= heard_at + SILENCE {
                return (held, Action::Fallback(Why::Silent));
            }
            if listed && now >= handshake_at + STALE {
                return (held, Action::Fallback(Why::Stale));
            }
            let carrying = |endpoint, mtu, probe| State::Carrying {
                endpoint,
                mtu,
                heard,
                heard_at,
                handshake_at,
                listed_at,
                moved_at,
                probe,
            };
            if d.endpoint != endpoint {
                let state = carrying(d.endpoint, mtu, probe);
                return (state, Action::Configure(d.endpoint));
            }
            if d.mtu != mtu {
                return (carrying(endpoint, d.mtu, probe), Action::Route(d.mtu));
            }
            if told.liveness == 0 {
                return (carrying(endpoint, mtu, probe), Action::None);
            }
            // Busy: data crossed after the peer was last heard from, or just
            // before.
            let busy = moved_at.is_some_and(|at| at + RECENT >= heard_at);
            let every = answers_every(told.liveness);
            match probe.step(heard_at, busy, listed, told.proven, every, now) {
                Step::Unproven => (held, Action::Fallback(Why::Unproven)),
                Step::Ask(nonce) => (carrying(endpoint, mtu, probe), Action::Ask(nonce)),
                Step::Wait => (carrying(endpoint, mtu, probe), Action::None),
            }
        }
    }
}

/// Where a pair goes when its peer says it left: held off as long as the
/// peer said.
fn left(told: Told, now: Instant) -> State {
    match told.left {
        Some(hold) if !hold.is_zero() => State::HeldOff { until: now + hold },
        _ => State::Carriage,
    }
}

/// What the device holds for a pair.
struct Setup {
    public_key: [u8; 32],
    blocks: Vec<Subnet>,
    /// The connection the key came on.
    link: Arc<IrohLink>,
}

struct Pair {
    state: State,
    setup: Option<Setup>,
    /// The connection WireGuard failed the pair on, while it is held off.
    held_on: Weak<IrohLink>,
    /// What was last logged of the pair failing WireGuard, so that the
    /// same failure on each retry is not logged again.
    failed: Option<String>,
    /// Whether the device's last reading left the pair's peer out, so that
    /// a peer that stays out is logged once.
    unlisted: bool,
    /// When this host last answered the peer's request to prove the path,
    /// and last left WireGuard because the peer said it had.
    answered_at: Option<Instant>,
    left_at: Option<Instant>,
    /// What WireGuard had sent the peer as of the last look, and the
    /// answer to its request that waits for WireGuard to send more.
    sent: Option<u64>,
    owed: Option<Owed>,
    /// The repeats of the `Left` this host sent when it left WireGuard.
    retell: Retell,
}

/// A peer's connection, and its WireGuard if it has one.
type Current = Option<(Arc<IrohLink>, Option<WireGuard>)>;

/// Moves pairs of hosts between the carriage and kernel WireGuard.
pub struct Switch {
    pub peers: Arc<Peers>,
    pub device: Arc<Device>,
}

impl Switch {
    /// Looks at every pair each [`TICK`], and answers the peers' requests
    /// each [`ANSWER_TICK`] between, until `stop` is dropped or sent to.
    // [spec:ars:req:network.wireguard]
    pub fn follow(&self, stop: &Receiver<()>) {
        let mut pairs: Vec<Pair> = (0..self.peers.ids.len())
            .map(|_| Pair {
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
            })
            .collect();
        let mut unread = String::new();
        let mut look = Instant::now() + TICK;
        loop {
            let wait = look.saturating_duration_since(Instant::now());
            if !matches!(
                stop.recv_timeout(wait.min(ANSWER_TICK)),
                Err(RecvTimeoutError::Timeout)
            ) {
                break;
            }
            let now = Instant::now();
            if now < look {
                self.answer_asks(&mut pairs, now);
            } else {
                look = now + TICK;
                self.tick(&mut pairs, &mut unread, now);
            }
        }
    }

    /// Answers the requests to prove the path that came since the last
    /// look, without waiting for the next: says `proven` where WireGuard has
    /// sent the keepalive an earlier poll had it send, reading the device
    /// for that alone, and has WireGuard send one for each new request.
    fn answer_asks(&self, pairs: &mut [Pair], now: Instant) {
        if pairs.iter().any(|p| p.owed.is_some_and(|o| o.fresh)) {
            let device = self.device.read().ok();
            for (peer, pair) in pairs.iter_mut().enumerate() {
                if pair.owed.is_some_and(|o| o.fresh) {
                    let sent = sent_to(pair, device.as_ref());
                    self.settle(pair, &self.peers.current(peer), sent, now);
                }
            }
        }
        for (peer, pair) in pairs.iter_mut().enumerate() {
            let current = self.peers.current(peer);
            let ask = current
                .as_ref()
                .and_then(|(link, _)| link.signals.take_ask());
            if let Some(nonce) = ask {
                self.follow_connection(peer, pair, &current);
                self.answer(peer, pair, &current, nonce, now);
            }
        }
    }

    fn name(&self, peer: usize) -> &str {
        &self.peers.table.peers[peer].name
    }

    /// What `device` says of the pair's peer, if the pair has one and
    /// `device` lists it. A reading that does not list it is logged, once
    /// until one lists it again.
    // [spec:ars:req:network.wireguard]
    fn heard(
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

    /// One look at every pair. `unread` is why the device could not be
    /// read last time, so that the same failure is logged once; a pair
    /// whose peer goes unread for [`SILENCE`] returns to the carriage.
    fn tick(&self, pairs: &mut [Pair], unread: &mut String, now: Instant) {
        let current: Vec<Current> = (0..pairs.len()).map(|p| self.peers.current(p)).collect();
        let mut device = None;
        if pairs.iter().any(|p| p.setup.is_some()) {
            match self.device.read() {
                Ok(read) => (device, *unread) = (Some(read), String::new()),
                Err(e) if format!("{e:#}") != *unread => {
                    *unread = format!("{e:#}");
                    warn!("mesh: {unread}");
                }
                Err(_) => {}
            }
        }
        for (peer, pair) in pairs.iter_mut().enumerate() {
            self.follow_connection(peer, pair, &current[peer]);
            let path = self.eligible(peer, &current);
            let heard = self.heard(peer, pair, device.as_ref());
            pair.sent = heard.map(|h| h.tx_bytes);
            self.settle(pair, &current[peer], pair.sent, now);
            let told = self.told(peer, pair, &current[peer], now);
            let before = pair.state;
            let (state, action) = next(before, path, heard, told, now);
            pair.state = state;
            if pair.retell.due(matches!(state, State::HeldOff { .. }), now) {
                signal(&current[peer], Signal::Left(hold_of(state, now)));
            }
            match action {
                Action::Fallback(Why::Left) => pair.left_at = Some(now),
                // Sent before `apply` moves the routes, so that it leaves
                // ahead of the carriage's packets for the peer.
                Action::Fallback(_) if pair.setup.is_some() => {
                    signal(&current[peer], Signal::Left(hold_of(state, now)));
                    pair.retell.start(now);
                }
                _ => {}
            }
            if let Err(e) = self.apply(peer, pair, before, action, &current[peer], path) {
                self.give_up(peer, pair, &current[peer], format!("{e:#}"), now);
            }
            if let (State::HeldOff { .. }, Some((link, _))) = (pair.state, &current[peer])
                && !matches!(before, State::HeldOff { .. })
            {
                pair.held_on = Arc::downgrade(link);
            }
            self.peers
                .carry(peer, matches!(pair.state, State::Carrying { .. }));
        }
    }

    /// What the peer said since the last look, once any request of its to
    /// prove the path is answered.
    // [spec:ars:req:network.wireguard]
    fn told(&self, peer: usize, pair: &mut Pair, current: &Current, now: Instant) -> Told {
        let Some((link, offer)) = current else {
            return Told::default();
        };
        let said = link.signals.take();
        if let Some(nonce) = said.ask {
            self.answer(peer, pair, current, nonce, now);
        }
        Told {
            liveness: offer.map_or(0, |o| o.liveness),
            later: offer.is_some_and(|o| o.public_key < self.device.public_key),
            proven: said.proven,
            left: said.left.map(|hold| held_for(hold, pair.left_at, now)),
        }
    }

    /// Answers the peer's request to prove the WireGuard path, at most once
    /// each [`ANSWER_EVERY`]: has WireGuard send it a keepalive at once and
    /// says so once the device shows it sent (see [`Owed`]), or at once
    /// without a reading to show it; with no WireGuard peer for it, says
    /// this host left. A device that refuses takes the pair off WireGuard.
    // [spec:ars:req:network.wireguard]
    fn answer(&self, peer: usize, pair: &mut Pair, current: &Current, nonce: u32, now: Instant) {
        if pair.answered_at.is_some_and(|at| now < at + ANSWER_EVERY) {
            return;
        }
        pair.answered_at = Some(now);
        let Some(setup) = &pair.setup else {
            return signal(current, Signal::Left(hold_of(pair.state, now)));
        };
        if let Err(e) = self.device.rearm(&setup.public_key, KEEPALIVE) {
            return self.give_up(peer, pair, current, format!("{e:#}"), now);
        }
        match pair.sent {
            Some(sent) => pair.owed = Some(Owed::new(nonce, sent, now)),
            None => signal(current, Signal::Proven(nonce)),
        }
    }

    /// Says `proven` for the answer the pair owes, once WireGuard has sent
    /// the peer more than `sent` says it had before.
    fn settle(&self, pair: &mut Pair, current: &Current, sent: Option<u64>, now: Instant) {
        let Some(owed) = &mut pair.owed else {
            return;
        };
        match owed.due(sent, now) {
            Due::Wait => {}
            Due::Say(nonce) => {
                signal(current, Signal::Proven(nonce));
                pair.owed = None;
            }
            Due::Forget => pair.owed = None,
        }
    }

    /// Ends what the device holds for a pair whose connection closed, or
    /// whose peer came back with another key; keeps it for a new
    /// connection of the same run. A pair held off on one connection is
    /// tried again at once on the next, which may have found another path.
    fn follow_connection(&self, peer: usize, pair: &mut Pair, current: &Current) {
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
    fn eligible(&self, peer: usize, current: &[Current]) -> Result<Direct, Why> {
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
    fn blocks(&self, peer: usize, link: &IrohLink) -> Vec<Subnet> {
        directory::blocks(&self.peers.table, peer, link.carried())
            .into_values()
            .collect()
    }

    // [spec:ars:req:network.wireguard]
    fn apply(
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
    fn tear_down(&self, peer: usize, pair: &mut Pair) {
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
    fn give_up(&self, peer: usize, pair: &mut Pair, current: &Current, why: String, now: Instant) {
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

/// Sends `signal` on the peer's connection, if it takes signals. A send
/// that fails is a signal lost, which [`super::liveness`] allows for.
fn signal(current: &Current, signal: Signal) {
    if let Some((link, Some(offer))) = current
        && offer.liveness > 0
    {
        let _ = link.conn.send_datagram(signal.encode());
    }
}

/// How long to hold a pair off once its peer said it left and holds off for
/// `hold`: as long, so that the two try again together, but never longer
/// than [`RETRY`], and all of RETRY when the peer took it out the same way
/// within the last RETRY (`last`), so that it cannot make this host's
/// routes churn.
// [spec:ars:req:network.wireguard]
pub fn held_for(hold: Duration, last: Option<Instant>, now: Instant) -> Duration {
    match hold.min(RETRY) {
        Duration::ZERO if last.is_some_and(|at| now < at + RETRY) => RETRY,
        hold => hold,
    }
}

/// How long a pair in `state` holds off before WireGuard is tried again.
fn hold_of(state: State, now: Instant) -> Duration {
    match state {
        State::HeldOff { until } => until.saturating_duration_since(now),
        _ => Duration::ZERO,
    }
}

/// What `device` says WireGuard has sent the pair's peer, if it lists it.
fn sent_to(pair: &Pair, device: Option<&netlink::Device>) -> Option<u64> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What a peer of an older version says: nothing.
    const OLDER: Told = Told {
        liveness: 0,
        later: false,
        proven: None,
        left: None,
    };

    fn direct(endpoint: &str, mtu: u32) -> Result<Direct, Why> {
        Ok(Direct {
            endpoint: endpoint.parse().unwrap(),
            mtu,
        })
    }

    const PEER: &str = "192.168.70.2:7844";

    fn heard(rx_bytes: u64, handshake: Option<u64>) -> Option<Heard> {
        sent(rx_bytes, 0, handshake)
    }

    fn sent(rx_bytes: u64, tx_bytes: u64, handshake: Option<u64>) -> Option<Heard> {
        Some(Heard {
            rx_bytes,
            tx_bytes,
            last_handshake: handshake.map(Duration::from_secs),
        })
    }

    /// The state of a pair WireGuard has carried since `t0`.
    fn carrying(t0: Instant) -> State {
        let confirming = State::Confirming {
            since: t0,
            endpoint: PEER.parse().unwrap(),
        };
        let (state, action) = next(
            confirming,
            direct(PEER, 8920),
            heard(148, Some(100)),
            OLDER,
            t0,
        );
        assert_eq!(action, Action::Route(8920));
        state
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn routes_move_only_after_a_handshake() {
        let t0 = Instant::now();
        let (state, action) = next(State::Carriage, direct(PEER, 8920), None, OLDER, t0);
        assert_eq!(action, Action::Configure(PEER.parse().unwrap()));
        // Configured, not yet answered: the carriage still carries the pair.
        let (state, action) = next(
            state,
            direct(PEER, 8920),
            heard(0, None),
            OLDER,
            t0 + CONFIRM / 2,
        );
        assert_eq!(action, Action::None);
        assert!(matches!(state, State::Confirming { .. }));
        let (state, action) = next(
            state,
            direct(PEER, 8920),
            heard(92, Some(7)),
            OLDER,
            t0 + CONFIRM / 2,
        );
        assert_eq!(action, Action::Route(8920));
        assert!(matches!(state, State::Carrying { mtu: 8920, .. }));
        // Paths that do not qualify are never tried.
        for why in [
            Why::NotDirect,
            Why::Narrow(1472),
            Why::NoWireGuard,
            Why::Gone,
        ] {
            assert_eq!(
                next(State::Carriage, Err(why), None, OLDER, t0),
                (State::Carriage, Action::None)
            );
        }
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unanswered_peers_stay_on_the_carriage_then_retry() {
        let t0 = Instant::now();
        let (state, _) = next(State::Carriage, direct(PEER, 8920), None, OLDER, t0);
        let (state, action) = next(
            state,
            direct(PEER, 8920),
            heard(0, None),
            OLDER,
            t0 + CONFIRM,
        );
        assert_eq!(action, Action::Fallback(Why::NoHandshake));
        assert_eq!(
            state,
            State::HeldOff {
                until: t0 + CONFIRM + RETRY
            }
        );
        let later = t0 + CONFIRM + RETRY;
        let (state, action) = next(state, direct(PEER, 8920), None, OLDER, later - TICK);
        assert_eq!(action, Action::None);
        let (state, _) = next(state, direct(PEER, 8920), None, OLDER, later);
        assert_eq!(state, State::Carriage);
        let (_, action) = next(state, direct(PEER, 8920), None, OLDER, later + TICK);
        assert_eq!(action, Action::Configure(PEER.parse().unwrap()));
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unqualified_paths_fall_back_at_once() {
        let t0 = Instant::now();
        for why in [Why::NotDirect, Why::Narrow(1400), Why::Gone] {
            let (state, action) = next(
                carrying(t0),
                Err(why),
                heard(148, Some(100)),
                OLDER,
                t0 + TICK,
            );
            assert_eq!((state, action), (State::Carriage, Action::Fallback(why)));
            // Not held off: it switches again as soon as the path qualifies.
            let confirming = State::Confirming {
                since: t0,
                endpoint: PEER.parse().unwrap(),
            };
            assert_eq!(
                next(confirming, Err(why), None, OLDER, t0 + TICK),
                (State::Carriage, Action::Fallback(why))
            );
        }
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn silence_or_stale_handshakes_fall_back() {
        let t0 = Instant::now();
        // Keepalives each second keep it.
        let mut state = carrying(t0);
        for s in 1..STALE.as_secs() {
            let now = t0 + Duration::from_secs(s);
            let action;
            (state, action) = next(
                state,
                direct(PEER, 8920),
                heard(148 + 32 * s, Some(100)),
                OLDER,
                now,
            );
            assert_eq!(action, Action::None, "{s} s");
            assert!(matches!(state, State::Carrying { heard_at, .. } if heard_at == now));
        }
        // ...until no handshake has completed for STALE.
        let at = t0 + STALE;
        let (state, action) = next(
            state,
            direct(PEER, 8920),
            heard(100_000, Some(100)),
            OLDER,
            at,
        );
        assert_eq!(action, Action::Fallback(Why::Stale));
        assert_eq!(state, State::HeldOff { until: at + RETRY });

        // A renewed handshake keeps it past that.
        let (state, _) = next(
            carrying(t0),
            direct(PEER, 8920),
            heard(200, Some(220)),
            OLDER,
            t0 + STALE - TICK,
        );
        let (_, action) = next(
            state,
            direct(PEER, 8920),
            heard(300, Some(220)),
            OLDER,
            t0 + STALE,
        );
        assert_eq!(action, Action::None);

        // A peer that only receives sends nothing until KEEPALIVE_TIMEOUT.
        let quiet = t0 + KEEPALIVE_TIMEOUT + Duration::from_secs(1);
        let (state, action) = next(
            carrying(t0),
            direct(PEER, 8920),
            heard(148, Some(100)),
            OLDER,
            quiet,
        );
        assert_eq!(action, Action::None);
        let (_, action) = next(
            state,
            direct(PEER, 8920),
            heard(148, Some(100)),
            OLDER,
            t0 + SILENCE,
        );
        assert_eq!(action, Action::Fallback(Why::Silent));
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unlisted_peers_are_not_silence_by_themselves() {
        let t0 = Instant::now();
        let path = direct(PEER, 8920);
        // Last heard from at t0, last listed at t1.
        let t1 = t0 + Duration::from_secs(10);
        let (state, _) = next(carrying(t0), path, heard(148, Some(100)), OLDER, t1);
        let (state, action) = next(state, path, None, OLDER, t0 + SILENCE);
        assert_eq!(action, Action::None);
        // Listed again, its counter shows whether anything came meanwhile.
        let later = t0 + SILENCE + TICK;
        let (_, action) = next(state, path, heard(212, Some(100)), OLDER, later);
        assert_eq!(action, Action::None);
        let (_, action) = next(state, path, heard(148, Some(100)), OLDER, later);
        assert_eq!(action, Action::Fallback(Why::Silent));
        // Unlisted for SILENCE, the pair cannot be watched: back it goes.
        let (state, action) = next(state, path, None, OLDER, t1 + SILENCE);
        assert_eq!(action, Action::Fallback(Why::Unlisted));
        assert_eq!(
            state,
            State::HeldOff {
                until: t1 + SILENCE + RETRY
            }
        );
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn endpoints_and_route_mtus_follow_the_path() {
        let t0 = Instant::now();
        let moved = "192.168.71.2:7844";
        let (state, action) = next(
            carrying(t0),
            direct(moved, 4000),
            heard(200, Some(100)),
            OLDER,
            t0 + TICK,
        );
        assert_eq!(action, Action::Configure(moved.parse().unwrap()));
        let (state, action) = next(
            state,
            direct(moved, 4000),
            heard(300, Some(100)),
            OLDER,
            t0 + 2 * TICK,
        );
        assert_eq!(action, Action::Route(4000));
        assert!(matches!(state, State::Carrying { mtu: 4000, .. }));
        // While confirming, a move configures the new endpoint, on the same
        // deadline.
        let confirming = State::Confirming {
            since: t0,
            endpoint: PEER.parse().unwrap(),
        };
        let (state, action) = next(confirming, direct(moved, 8920), None, OLDER, t0 + TICK);
        assert_eq!(action, Action::Configure(moved.parse().unwrap()));
        assert_eq!(
            state,
            State::Confirming {
                since: t0,
                endpoint: moved.parse().unwrap()
            }
        );
    }

    #[test]
    fn the_bounds_come_from_wireguards_timers() {
        assert_eq!(CONFIRM, Duration::from_secs(10));
        assert_eq!(SILENCE, Duration::from_secs(15));
        assert_eq!(STALE, Duration::from_secs(141));
        assert!(SILENCE > KEEPALIVE_TIMEOUT);
        assert_eq!(
            Why::Narrow(1472).to_string(),
            "the path carries UDP payloads of only 1472 bytes"
        );
        assert!(Why::Silent.to_string().contains("15 s"));
        assert_eq!(
            Why::Unlisted.to_string(),
            "arswg0 has not listed it as a peer for 15 s"
        );
        assert!(Why::Stale.to_string().contains("141 s"));
    }

    /// What a peer that takes signals says: `proven` and `left`.
    fn told(proven: Option<(u32, Instant)>, left: Option<Duration>) -> Told {
        Told {
            liveness: crate::mesh::hello::LIVENESS,
            later: false,
            proven,
            left,
        }
    }

    /// Runs a carrying pair each tick for `secs` with a peer that takes
    /// signals, answering each request a tick later and, if `answers`, over
    /// WireGuard too, while `traffic` gives the bytes that cross each way
    /// (received, sent) in the tick that ends so long after `t0`; returns
    /// what was done that was not [`Action::None`], and when.
    fn probed(
        t0: Instant,
        secs: u64,
        answers: bool,
        traffic: impl Fn(Duration) -> (u64, u64),
    ) -> Vec<(Duration, Action)> {
        let (mut state, mut asked, mut done) = (carrying(t0), None, vec![]);
        let (mut rx, mut tx) = (148, 0);
        let mut now = t0;
        while now < t0 + Duration::from_secs(secs) && matches!(state, State::Carrying { .. }) {
            now += TICK;
            let (brought, sent_now) = traffic(now - t0);
            (rx, tx) = (rx + brought, tx + sent_now);
            let proven = asked.take().map(|nonce| (nonce, now));
            if proven.is_some() && answers {
                rx += 32;
            }
            let action;
            (state, action) = next(
                state,
                direct(PEER, 8920),
                sent(rx, tx, Some(100)),
                told(proven, None),
                now,
            );
            if let Action::Ask(nonce) = action {
                asked = Some(nonce);
            }
            if action != Action::None {
                done.push((now - t0, action));
            }
        }
        done
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn quiet_peers_that_answer_stay_in_wireguard() {
        let t0 = Instant::now();
        let done = probed(t0, 60, true, |_| (0, 0));
        // Asked each time it has been quiet for QUIET, answered a tick later,
        // and never taken out, where the passive bound alone would let it be
        // quiet for 15 s each time.
        assert!(done.iter().all(|(_, a)| matches!(a, Action::Ask(_))));
        assert_eq!(done[0].0, crate::mesh::liveness::AT_REST.quiet);
        assert!(
            done.windows(2)
                .all(|w| w[1].0 - w[0].0 == Duration::from_millis(3100))
        );
        assert_eq!(done.len(), 19);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn peers_silent_when_asked_fall_back_in_seconds() {
        let t0 = Instant::now();
        let done = probed(t0, 60, false, |_| (0, 0));
        let (at, last) = *done.last().unwrap();
        assert_eq!(last, Action::Fallback(Why::Unproven));
        assert_eq!(done.len(), 3, "{done:?}");
        assert!(at < Duration::from_secs(6), "{at:?}");
        // A peer that never says it answered is left to the passive bound.
        let mut state = carrying(t0);
        let mut action = Action::None;
        let mut now = t0;
        while action != Action::Fallback(Why::Silent) {
            now += TICK;
            assert!(now < t0 + SILENCE + TICK);
            (state, action) = next(
                state,
                direct(PEER, 8920),
                heard(148, Some(100)),
                told(None, None),
                now,
            );
        }
        assert_eq!(now, t0 + SILENCE);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn busy_pairs_cut_off_leave_within_a_second() {
        let t0 = Instant::now();
        let second = Duration::from_secs(2);
        // About 1000 packets a second each way, until nothing more comes at
        // 2 s; asked 200 ms later and answered a tick after each request,
        // with nothing following within 300 ms, twice.
        for sends in [true, false] {
            let traffic = |at| match at <= second {
                true => (9600, 9600),
                false => (0, if sends { 9600 } else { 0 }),
            };
            let done = probed(t0, 10, false, traffic);
            let at = |ms| second + Duration::from_millis(ms);
            assert_eq!(
                done,
                [
                    (at(200), Action::Ask(1)),
                    (at(600), Action::Ask(2)),
                    (at(1000), Action::Fallback(Why::Unproven))
                ],
                "{sends}"
            );
        }
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn one_way_traffic_keeps_answered_pairs_in() {
        let t0 = Instant::now();
        // This host sends, the peer only answers: asked over and over, at
        // most every 300 ms, and never taken out.
        let done = probed(t0, 60, true, |_| (0, 9600));
        assert!(done.iter().all(|(_, a)| matches!(a, Action::Ask(_))));
        assert!(done.len() > 100, "{}", done.len());
        let least = done.windows(2).map(|w| w[1].0 - w[0].0).min().unwrap();
        assert!(least >= Duration::from_millis(300), "{least:?}");
        // Keepalives alone are not data: asked as at rest.
        let keepalives = |at: Duration| {
            (
                0,
                if at.as_millis().is_multiple_of(1000) {
                    32
                } else {
                    0
                },
            )
        };
        let done = probed(t0, 60, true, keepalives);
        assert_eq!(done[0].0, crate::mesh::liveness::AT_REST.quiet);
        assert_eq!(done.len(), 19);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn a_peer_that_left_takes_the_pair_out() {
        let t0 = Instant::now();
        let path = direct(PEER, 8920);
        let left = |hold| told(None, Some(hold));
        let now = t0 + TICK;
        let (state, action) = next(carrying(t0), path, heard(148, Some(100)), left(RETRY), now);
        assert_eq!(action, Action::Fallback(Why::Left));
        assert_eq!(state, State::HeldOff { until: now + RETRY });
        let (state, _) = next(
            carrying(t0),
            path,
            heard(148, Some(100)),
            left(Duration::ZERO),
            now,
        );
        assert_eq!(state, State::Carriage);
        // A pair being set up is taken out too, so that the two try again
        // together; one on the carriage stays there, and none is moved in.
        let confirming = State::Confirming {
            since: t0,
            endpoint: PEER.parse().unwrap(),
        };
        let (after, action) = next(confirming, path, heard(0, None), left(RETRY), now);
        let held = State::HeldOff { until: now + RETRY };
        assert_eq!((after, action), (held, Action::Fallback(Why::Left)));
        for state in [State::Carriage, held] {
            for hold in [RETRY, Duration::ZERO] {
                let (after, action) = next(state, path, heard(0, None), left(hold), now);
                assert!(!matches!(after, State::Carrying { .. }));
                assert!(matches!(action, Action::None | Action::Configure(_)));
            }
        }
        let (after, _) = next(
            confirming,
            path,
            heard(148, Some(100)),
            left(Duration::ZERO),
            now,
        );
        assert_eq!(after, State::Carriage);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn a_peer_cannot_churn_this_hosts_routes() {
        let now = Instant::now();
        // As long as it holds off, never longer than RETRY...
        assert_eq!(
            held_for(Duration::from_secs(12), None, now),
            Duration::from_secs(12)
        );
        assert_eq!(held_for(Duration::from_secs(3600), None, now), RETRY);
        assert_eq!(held_for(Duration::ZERO, None, now), Duration::ZERO);
        // ...and all of RETRY when it took the pair out within the last RETRY.
        let earlier = Some(now - RETRY / 2);
        assert_eq!(held_for(Duration::ZERO, earlier, now), RETRY);
        assert_eq!(
            held_for(Duration::ZERO, Some(now - RETRY), now),
            Duration::ZERO
        );
        assert_eq!(
            Why::Unproven.to_string(),
            "nothing came over WireGuard when it was asked to send, 2 times in a row"
        );
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn the_greater_key_sets_the_pair_up_later() {
        let t0 = Instant::now();
        let path = direct(PEER, 8920);
        let later = Told {
            later: true,
            ..OLDER
        };
        let (state, action) = next(State::Carriage, path, None, later, t0);
        let waiting = State::Waiting {
            until: t0 + STAGGER,
        };
        assert_eq!((state, action), (waiting, Action::None));
        let (state, action) = next(state, path, None, later, t0 + STAGGER - TICK);
        assert_eq!(action, Action::None);
        let (state, action) = next(state, path, None, later, t0 + STAGGER);
        assert_eq!(action, Action::Configure(PEER.parse().unwrap()));
        let since = t0 + STAGGER;
        let endpoint = PEER.parse().unwrap();
        assert_eq!(state, State::Confirming { since, endpoint });
        // A path that stops qualifying meanwhile ends the wait.
        let stopped = next(waiting, Err(Why::NotDirect), None, later, t0);
        assert_eq!(stopped, (State::Carriage, Action::None));
        assert!(STAGGER < CONFIRM / 2);
    }
}
