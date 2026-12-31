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

mod apply;
mod carrying;
mod pair;
mod signals;
mod state;
#[cfg(test)]
mod testing;

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use self::pair::{Current, Pair};
pub use self::signals::held_for;
use self::signals::{hold_of, signal};
pub use self::state::{Action, Direct, Heard, State, Told, Why, next};
use super::liveness::Signal;
use super::peers::Peers;
use super::wireguard::{Device, KEEPALIVE_TIMEOUT, REKEY_AFTER_TIME, REKEY_TIMEOUT};
use arsonist_base::warn;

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
        let mut pairs: Vec<Pair> = (0..self.peers.ids.len()).map(|_| Pair::new()).collect();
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

    fn name(&self, peer: usize) -> &str {
        &self.peers.table.peers[peer].name
    }
}
