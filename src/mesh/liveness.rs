//! What two hosts whose pair kernel WireGuard carries tell each other of
//! it over their iroh connection, so that neither waits out
//! [`super::switch::SILENCE`] to learn what the other knows: that one left
//! WireGuard, or that WireGuard brings nothing from it any more.
//!
//! The signals are QUIC datagrams on the connection, beside the carriage's
//! packets, not a stream: the directory takes the connection's next
//! incoming stream after the hello, so a stream of this host's would race
//! it, while datagrams take no part in the order of streams. A carried
//! datagram is one whole IPv4 packet, whose first byte is 0x4_, so one that
//! starts with [`TAG`] is never a packet. A host sends them only to a peer
//! whose hello says `wireguard-liveness`, which a host of an older version
//! leaves out and, like any line it does not know, ignores: such a host
//! never gets a signal it would count as a packet that is not IPv4, and is
//! never asked.
//!
//! A datagram can be lost, so no signal is needed for anything to work. A
//! lost [`Signal::Ask`] or [`Signal::Proven`] decides nothing, and a pair
//! whose peer's [`Signal::Left`] was lost goes quiet, so the host asks, and
//! the peer answers that it left. A host that left says so [`RETELL`] times
//! more, so that the peer seldom has to ask. [`Signal::Left`] only ever
//! takes a pair out of WireGuard: only a completed handshake moves one in.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;

/// How long the peer may send nothing over WireGuard before it is asked to
/// prove the path. With nothing holding it back, a working peer sends a
/// keepalive each second ([`super::switch::KEEPALIVE`]); what it receives
/// holds that back, for 2-3 s between two idle hosts' keepalives, so that
/// a pair at rest on idle hosts is seldom asked, while a peer held back
/// longer, by one-way traffic (10-12 s) or by keepalives under load (up to
/// 6.1 s with 90 busy loops on 30 CPUs), is asked long before
/// [`super::switch::SILENCE`].
pub const QUIET: Duration = Duration::from_secs(3);

/// How long after the peer says it answered its keepalive may take to
/// arrive. On 9000-byte veths, from the request to the device to the
/// keepalive's arrival took 1 ms in the median and at most 131 ms, and at
/// most 235 ms with 90 busy loops on 30 CPUs.
pub const GRACE: Duration = Duration::from_secs(1);

/// How long a request waits for the peer to say it answered. One that waits
/// longer was lost, or reached a mesh that did not act, and decides
/// nothing.
pub const ANSWER: Duration = Duration::from_secs(2);

/// How many requests in a row the peer must answer with nothing following
/// over WireGuard before the pair returns to the carriage, so that one
/// keepalive lost on a busy path does not take it out for
/// [`super::switch::RETRY`].
pub const MISSES: u8 = 2;

/// The most often this host answers one peer's requests: twice as often as
/// a peer that waits [`GRACE`] between them asks.
pub const ANSWER_EVERY: Duration = Duration::from_millis(500);

/// How many times more a host that left WireGuard and holds the pair off
/// sends [`Signal::Left`], and how far apart: at each look at the pair for
/// a second. While iroh holds more than one path to the peer's one
/// address, all of them available, noq drops the datagrams it has queued
/// whenever it next sends on another: in the netns harness, 5 of 53
/// signals a host sent then, each counted in
/// `datagrams_dropped_on_path_switch`, and none of 25 sent over one path.
/// A peer that misses every repeat learns once it has gone [`QUIET`] and
/// asks.
pub const RETELL: u8 = 9;
pub const RETELL_EVERY: Duration = Duration::from_millis(100);

/// The first byte of every signal; a carried packet's is 0x4_.
pub const TAG: u8 = 0;

const ASK: u8 = 1;
const PROVEN: u8 = 2;
const LEFT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Prove the WireGuard path: have WireGuard send a keepalive at once.
    Ask(u32),
    /// WireGuard was told to send the keepalive asked for under this nonce.
    Proven(u32),
    /// The sender has no WireGuard peer for the receiver any more, and will
    /// not try again for this long.
    Left(Duration),
}

impl Signal {
    /// `TAG`, the kind and a big-endian `u32`: the nonce, or for
    /// [`Signal::Left`] milliseconds.
    pub fn encode(self) -> Bytes {
        let (kind, value) = match self {
            Signal::Ask(nonce) => (ASK, nonce),
            Signal::Proven(nonce) => (PROVEN, nonce),
            Signal::Left(hold) => (LEFT, u32::try_from(hold.as_millis()).unwrap_or(u32::MAX)),
        };
        let mut bytes = vec![TAG, kind];
        bytes.extend_from_slice(&value.to_be_bytes());
        Bytes::from(bytes)
    }

    /// What [`Self::encode`] makes, read back. A kind this host does not
    /// know, and bytes past the value, are what a later version added, and
    /// are ignored.
    pub fn decode(bytes: &[u8]) -> Option<Signal> {
        let (&[TAG, kind], rest) = bytes.split_first_chunk::<2>()? else {
            return None;
        };
        let value = u32::from_be_bytes(*rest.first_chunk::<4>()?);
        match kind {
            ASK => Some(Signal::Ask(value)),
            PROVEN => Some(Signal::Proven(value)),
            LEFT => Some(Signal::Left(Duration::from_millis(value.into()))),
            _ => None,
        }
    }
}

/// What the peer said on one connection since the switch last looked: the
/// latest of each kind, so that however many arrive they cost one look.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Said {
    pub ask: Option<u32>,
    pub proven: Option<u32>,
    pub left: Option<Duration>,
}

#[derive(Debug, Default)]
pub struct Inbox(Mutex<Said>);

impl Inbox {
    pub fn put(&self, signal: Signal) {
        let mut said = self.0.lock().expect("inbox lock");
        match signal {
            Signal::Ask(nonce) => said.ask = Some(nonce),
            Signal::Proven(nonce) => said.proven = Some(nonce),
            Signal::Left(hold) => said.left = Some(hold),
        }
    }

    pub fn take(&self) -> Said {
        std::mem::take(&mut *self.0.lock().expect("inbox lock"))
    }
}

/// Takes the signals out of `datagrams`, which one connection received,
/// into `inbox`, leaving its packets at the front in the order they came;
/// returns how many packets there are.
pub fn sort_out(datagrams: &mut [Bytes], inbox: &Inbox) -> usize {
    let mut packets = 0;
    for i in 0..datagrams.len() {
        if datagrams[i].first() == Some(&TAG) {
            if let Some(signal) = Signal::decode(&datagrams[i]) {
                inbox.put(signal);
            }
        } else {
            datagrams.swap(packets, i);
            packets += 1;
        }
    }
    packets
}

/// The repeats of this host's [`Signal::Left`] to one peer still to send:
/// when the last went, and how many are left.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Retell(Option<(Instant, u8)>);

impl Retell {
    /// Owes the peer [`RETELL`] repeats of a [`Signal::Left`] sent at `now`.
    pub fn start(&mut self, now: Instant) {
        self.0 = Some((now, RETELL));
    }

    /// Whether to send [`Signal::Left`] again at `now`: each
    /// [`RETELL_EVERY`], [`RETELL`] times, while the pair is `held` off, and
    /// never after a look at which it is not.
    pub fn due(&mut self, held: bool, now: Instant) -> bool {
        match self.0 {
            Some((at, more)) if held && more > 0 => {
                let due = now >= at + RETELL_EVERY;
                if due {
                    self.0 = Some((now, more - 1));
                }
                due
            }
            _ => {
                self.0 = None;
                false
            }
        }
    }
}

/// What to do about a quiet peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Wait,
    /// Send it [`Signal::Ask`] with this nonce.
    Ask(u32),
    /// It answered [`MISSES`] requests in a row and nothing followed over
    /// WireGuard: the path does not carry what it sends.
    Unproven,
}

/// One pair's requests while WireGuard carries it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Probe {
    nonce: u32,
    /// When the peer was last heard from over WireGuard, as of the last
    /// step: the quiet spell the requests and misses belong to.
    spell: Option<Instant>,
    /// When the request in flight went out, and when the peer said it
    /// answered.
    asked: Option<(Instant, Option<Instant>)>,
    misses: u8,
}

impl Probe {
    /// The next step, given when the peer was last heard from over
    /// WireGuard, whether the device's last reading listed it (one that
    /// did not cannot show whether anything came), and the nonce of a
    /// request the peer has said it answered since the last step.
    // [spec:ars:req:network.wireguard]
    pub fn step(
        &mut self,
        heard_at: Instant,
        listed: bool,
        proven: Option<u32>,
        now: Instant,
    ) -> Step {
        if self.spell != Some(heard_at) {
            // Something came: whatever was asked is answered.
            *self = Probe {
                nonce: self.nonce,
                spell: Some(heard_at),
                ..Probe::default()
            };
        }
        if let Some((at, None)) = self.asked
            && proven == Some(self.nonce)
        {
            self.asked = Some((at, Some(now)));
        }
        match self.asked {
            Some((_, Some(said))) if listed && now >= said + GRACE => {
                self.misses += 1;
                if self.misses >= MISSES {
                    return Step::Unproven;
                }
                self.asked = None;
            }
            Some((at, None)) if now >= at + ANSWER => self.asked = None,
            Some(_) => return Step::Wait,
            None => {}
        }
        if now < heard_at + QUIET {
            return Step::Wait;
        }
        self.nonce = self.nonce.wrapping_add(1);
        self.asked = Some((now, None));
        Step::Ask(self.nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: Duration = Duration::from_millis(100);

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn signals_round_trip_and_unknown_ones_are_ignored() {
        for signal in [
            Signal::Ask(7),
            Signal::Proven(u32::MAX),
            Signal::Left(Duration::from_secs(30)),
            Signal::Left(Duration::ZERO),
        ] {
            let bytes = signal.encode();
            assert_eq!(bytes.len(), 6);
            assert_eq!(Signal::decode(&bytes), Some(signal));
            // What a later version appends is ignored.
            let longer = [&bytes[..], &b"more"[..]].concat();
            assert_eq!(Signal::decode(&longer), Some(signal));
            assert_eq!(Signal::decode(&bytes[..5]), None);
        }
        assert_eq!(Signal::decode(&[TAG, 9, 0, 0, 0, 1]), None);
        assert_eq!(Signal::decode(&[1, ASK, 0, 0, 0, 1]), None);
        assert_eq!(Signal::decode(&[]), None);
    }

    // [spec:ars:req:network.wireguard/test]
    // [spec:ars:req:network.carriage+1/test]
    #[test]
    fn signals_leave_the_packets_in_order() {
        let packet = |n: u8| Bytes::from(vec![0x45, n, 0, 20]);
        let inbox = Inbox::default();
        let mut datagrams = vec![
            Signal::Ask(1).encode(),
            packet(1),
            Signal::Left(Duration::from_secs(3)).encode(),
            packet(2),
            Bytes::from_static(&[TAG, 0xee]),
            Signal::Ask(2).encode(),
            packet(3),
        ];
        let n = sort_out(&mut datagrams, &inbox);
        assert_eq!(&datagrams[..n], &[packet(1), packet(2), packet(3)]);
        // The latest of each kind.
        let said = inbox.take();
        assert_eq!(
            said,
            Said {
                ask: Some(2),
                proven: None,
                left: Some(Duration::from_secs(3))
            }
        );
        assert_eq!(inbox.take(), Said::default());
        let mut packets = vec![packet(4), packet(5)];
        assert_eq!(sort_out(&mut packets, &inbox), 2);
        assert_eq!(packets, [packet(4), packet(5)]);
    }

    /// Steps `probe` every tick from `from` until `to`, with the peer last
    /// heard from at `heard_at`, answering each request once `answer` after
    /// it; returns each step that was not [`Step::Wait`], and when, up to the
    /// first [`Step::Unproven`].
    fn run(
        probe: &mut Probe,
        heard_at: Instant,
        from: Instant,
        to: Instant,
        answer: Option<Duration>,
    ) -> Vec<(Duration, Step)> {
        let mut steps = vec![];
        let mut answering: Option<(Instant, u32)> = None;
        let mut now = from;
        while now < to {
            let proven = match answering {
                Some((at, nonce)) if now >= at => {
                    answering = None;
                    Some(nonce)
                }
                _ => None,
            };
            let step = probe.step(heard_at, true, proven, now);
            if let (Step::Ask(nonce), Some(after)) = (step, answer) {
                answering = Some((now + after, nonce));
            }
            if step != Step::Wait {
                steps.push((now - from, step));
            }
            if step == Step::Unproven {
                break;
            }
            now += TICK;
        }
        steps
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn quiet_peers_are_asked_after_three_seconds() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let steps = run(&mut probe, t0, t0, t0 + QUIET + TICK, None);
        assert_eq!(steps, [(QUIET, Step::Ask(1))]);
        // Anything that comes answers it, and the quiet starts again.
        let heard = t0 + QUIET + TICK;
        let steps = run(&mut probe, heard, heard, heard + QUIET + TICK, None);
        assert_eq!(steps, [(QUIET, Step::Ask(2))]);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn two_answered_requests_without_traffic_mean_unproven() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let said = 2 * TICK;
        let steps = run(&mut probe, t0, t0, t0 + Duration::from_secs(15), Some(said));
        // Asked at QUIET; answered a moment later and nothing came within
        // GRACE: asked again at once; the same again, and that is the end.
        let again = QUIET + said + GRACE;
        assert_eq!(
            steps,
            [
                (QUIET, Step::Ask(1)),
                (again, Step::Ask(2)),
                (again + said + GRACE, Step::Unproven)
            ]
        );
        assert!(again + said + GRACE < Duration::from_secs(6));
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unanswered_requests_decide_nothing() {
        // A peer whose mesh never answers (an older version, or iroh down) is
        // asked once each ANSWER, and never found unproven: the passive bound
        // decides.
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let steps = run(&mut probe, t0, t0, t0 + Duration::from_secs(15), None);
        assert!(steps.iter().all(|(_, s)| matches!(s, Step::Ask(_))));
        let at: Vec<_> = steps.iter().map(|(at, _)| at.as_secs_f64()).collect();
        assert_eq!(at, [3.0, 5.0, 7.0, 9.0, 11.0, 13.0]);
        // A miss is forgotten once anything comes.
        let mut probe = Probe::default();
        let steps = run(&mut probe, t0, t0, t0 + Duration::from_secs(5), Some(TICK));
        assert_eq!(steps.last().unwrap().1, Step::Ask(2));
        let heard = t0 + Duration::from_secs(5);
        let steps = run(&mut probe, heard, heard, heard + QUIET + TICK, Some(TICK));
        assert_eq!(steps, [(QUIET, Step::Ask(3))]);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn readings_without_the_peer_decide_nothing() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        assert_eq!(probe.step(t0, true, None, t0 + QUIET), Step::Ask(1));
        let said = t0 + QUIET + TICK;
        assert_eq!(probe.step(t0, true, Some(1), said), Step::Wait);
        // A reading that did not list the peer cannot show that nothing came.
        assert_eq!(probe.step(t0, false, None, said + GRACE), Step::Wait);
        assert_eq!(probe.step(t0, true, None, said + GRACE), Step::Ask(2));
        // An answer to another request is none to this one.
        let mut other = Probe::default();
        other.step(t0, true, None, t0 + QUIET);
        other.step(t0, true, Some(7), said);
        assert_eq!(other.step(t0, true, None, said + GRACE), Step::Wait);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn left_is_said_again_while_held_off() {
        let t0 = Instant::now();
        let mut retell = Retell::default();
        retell.start(t0);
        let sent: Vec<u32> = (1..=20)
            .map(|n| t0 + n * Duration::from_millis(100))
            .filter(|&now| retell.due(true, now))
            .map(|now| (now - t0).as_millis() as u32)
            .collect();
        assert_eq!(sent, [100, 200, 300, 400, 500, 600, 700, 800, 900]);
        assert!(!retell.due(true, t0 + QUIET));
        // A pair that is not held off is owed nothing, however soon after.
        retell.start(t0);
        assert!(!retell.due(false, t0 + RETELL_EVERY));
        assert!(!retell.due(true, t0 + 2 * RETELL_EVERY));
        assert!(!Retell::default().due(true, t0 + QUIET));
    }

    #[test]
    fn the_bounds_sit_inside_the_passive_one() {
        use crate::mesh::switch::{KEEPALIVE, SILENCE};
        // Asked only once held back past two keepalives; however slowly the
        // peer says it answered, unproven before SILENCE; and a peer asking as
        // often as it may is always answered.
        assert!(QUIET > 2 * Duration::from_secs(KEEPALIVE.into()));
        assert!(QUIET + u32::from(MISSES) * (ANSWER + GRACE) < SILENCE);
        assert!(ANSWER_EVERY * 2 <= GRACE);
        // The repeats of Left are all sent before a peer that missed them
        // would ask.
        assert!(RETELL_EVERY * (u32::from(RETELL) + 1) < QUIET);
    }
}
