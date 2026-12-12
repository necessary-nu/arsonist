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

/// How a request to prove the path goes: how long the peer may send
/// nothing over WireGuard before it is asked (`quiet`), how long after it
/// says it answered its keepalive may take to arrive (`grace`), and how
/// long the request waits for it to say so (`answer`); one that waits
/// longer was lost, or reached a mesh that did not act, and decides
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    pub quiet: Duration,
    pub grace: Duration,
    pub answer: Duration,
}

/// A pair at rest. With nothing holding it back, a working peer sends a
/// keepalive each second ([`super::switch::KEEPALIVE`]); what it receives
/// holds that back, for 2-3 s between two idle hosts' keepalives, so that
/// a pair at rest on idle hosts is seldom asked, while a peer held back
/// longer, by one-way traffic (10-12 s) or by keepalives under load (up to
/// 6.1 s with 90 busy loops on 30 CPUs), is asked long before
/// [`super::switch::SILENCE`]. On 9000-byte veths, from the request to the
/// device to the keepalive's arrival took 1 ms in the median and at most
/// 131 ms, and at most 235 ms with 90 busy loops on 30 CPUs.
pub const AT_REST: Pace = Pace {
    quiet: Duration::from_secs(3),
    grace: Duration::from_secs(1),
    answer: Duration::from_secs(2),
};

/// A busy pair: one whose data crossed WireGuard, either way, within
/// [`RECENT`] of the last that came from the peer, or since. Such a peer
/// that goes quiet has most likely been cut off, and the pair's traffic
/// stalls until the pair leaves, so two looks with nothing from it are
/// enough to ask: a pause in the pair's traffic costs only a request and a
/// keepalive. The keepalive and the answer travel the same way, from the
/// peer to this host, so the path's round trip does not count against
/// `grace`, which need only cover how much later the kernel delivers the
/// one than the mesh the other. Anything that comes ends the requests, so
/// the pair leaves only once nothing at all has come for about a second,
/// through two answered requests.
pub const BUSY: Pace = Pace {
    quiet: Duration::from_millis(200),
    grace: Duration::from_millis(300),
    answer: Duration::from_secs(1),
};

/// How long before the peer was last heard from the pair's data may have
/// crossed for its quiet spell to be a busy pair's: long enough to take in
/// a lone acknowledgement after the last data, short enough that a pair
/// whose traffic ended is asked once or twice more and then rests.
pub const RECENT: Duration = Duration::from_millis(500);

/// More than this many bytes to or from the peer in one look are data:
/// WireGuard's own messages are 148 bytes (a handshake's initiation), 92
/// (its response) and 32 (a keepalive), and one look sees at most a
/// handshake and a keepalive or two of them.
pub const CHATTER: u64 = 256;

/// How many requests in a row the peer must answer with nothing following
/// over WireGuard before the pair returns to the carriage, so that one
/// keepalive lost on a busy path does not take it out for
/// [`super::switch::RETRY`].
pub const MISSES: u8 = 2;

/// The most often this host answers one peer's requests. A host asks a
/// peer again only once the answer to its last request has come and
/// [`answers_every`] has passed since, or the last request has had its
/// `answer` time, so that a peer never finds a request too soon after its
/// last answer.
pub const ANSWER_EVERY: Duration = Duration::from_millis(100);

/// How long after a peer's answer to wait before asking it again, so that
/// it does not ignore the request: a peer whose hello names version 1 of
/// the signals answers at most every 500 ms, a later one every
/// [`ANSWER_EVERY`].
pub fn answers_every(version: u32) -> Duration {
    match version {
        0 | 1 => Duration::from_millis(500),
        _ => ANSWER_EVERY,
    }
}

/// A keepalive this host had WireGuard send at the peer's request, whose
/// [`Signal::Proven`] waits until the device shows that WireGuard has sent
/// the peer something since: a kernel too busy to send it says nothing,
/// and the request decides nothing, where `proven` would count the
/// keepalive it has yet to send against the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owed {
    nonce: u32,
    /// What WireGuard had sent the peer, as of the last reading before.
    sent: u64,
    at: Instant,
    /// Whether no reading has been looked at since.
    pub fresh: bool,
}

/// What to do about an [`Owed`] answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    Wait,
    /// Send [`Signal::Proven`] with this nonce.
    Say(u32),
    /// No asking host waits this long: forget it.
    Forget,
}

impl Owed {
    pub fn new(nonce: u32, sent: u64, at: Instant) -> Owed {
        Owed {
            nonce,
            sent,
            at,
            fresh: true,
        }
    }

    /// Given what the device now says WireGuard has sent the peer (none if
    /// it was not read or did not list the peer).
    // [spec:ars:req:network.wireguard]
    pub fn due(&mut self, sent: Option<u64>, now: Instant) -> Due {
        self.fresh = false;
        match sent {
            Some(sent) if sent > self.sent => Due::Say(self.nonce),
            _ if now >= self.at + AT_REST.answer => Due::Forget,
            _ => Due::Wait,
        }
    }
}

/// How many times more a host that left WireGuard and holds the pair off
/// sends [`Signal::Left`], and how far apart: at each look at the pair for
/// a second. While iroh holds more than one path to the peer's one
/// address, all of them available, noq drops the datagrams it has queued
/// whenever it next sends on another: in the netns harness, 5 of 53
/// signals a host sent then, each counted in
/// `datagrams_dropped_on_path_switch`, and none of 25 sent over one path.
/// A peer that misses every repeat learns once it has gone quiet long
/// enough to ask.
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
/// latest of each kind, so that however many arrive they cost one look,
/// and when the latest `proven` came.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Said {
    pub ask: Option<u32>,
    pub proven: Option<(u32, Instant)>,
    pub left: Option<Duration>,
}

#[derive(Debug, Default)]
pub struct Inbox(Mutex<Said>);

impl Inbox {
    pub fn put(&self, signal: Signal, now: Instant) {
        let mut said = self.0.lock().expect("inbox lock");
        match signal {
            Signal::Ask(nonce) => said.ask = Some(nonce),
            Signal::Proven(nonce) => said.proven = Some((nonce, now)),
            Signal::Left(hold) => said.left = Some(hold),
        }
    }

    pub fn take(&self) -> Said {
        std::mem::take(&mut *self.0.lock().expect("inbox lock"))
    }

    /// The latest request to prove the path, leaving the rest.
    pub fn take_ask(&self) -> Option<u32> {
        self.0.lock().expect("inbox lock").ask.take()
    }
}

/// Takes the signals out of `datagrams`, which one connection received at
/// `now`, into `inbox`, leaving its packets at the front in the order they
/// came; returns how many packets there are.
pub fn sort_out(datagrams: &mut [Bytes], inbox: &Inbox, now: Instant) -> usize {
    let mut packets = 0;
    for i in 0..datagrams.len() {
        if datagrams[i].first() == Some(&TAG) {
            if let Some(signal) = Signal::decode(&datagrams[i]) {
                inbox.put(signal, now);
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

/// A request to prove the path: its nonce, when it went out, whether at
/// [`BUSY`]'s pace, and when the peer's answer came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    nonce: u32,
    at: Instant,
    busy: bool,
    said: Option<Instant>,
}

impl Request {
    fn pace(&self) -> Pace {
        if self.busy { BUSY } else { AT_REST }
    }
}

/// One pair's requests while WireGuard carries it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Probe {
    /// The last request, of whatever spell: the next waits for the peer to
    /// be able to answer.
    last: Option<Request>,
    /// When the peer was last heard from over WireGuard, as of the last
    /// step: the quiet spell the misses belong to.
    spell: Option<Instant>,
    /// Whether `last` belongs to this spell and is still to be judged.
    open: bool,
    misses: u8,
}

impl Probe {
    /// The next step, given when the peer was last heard from over
    /// WireGuard, whether the pair is busy, whether the device's last
    /// reading listed the peer (one that did not cannot show whether
    /// anything came), the nonce of a request the peer has said it
    /// answered since the last step and when that came, and how soon after
    /// an answer the peer answers again ([`answers_every`]).
    // [spec:ars:req:network.wireguard]
    pub fn step(
        &mut self,
        heard_at: Instant,
        busy: bool,
        listed: bool,
        proven: Option<(u32, Instant)>,
        every: Duration,
        now: Instant,
    ) -> Step {
        if self.spell != Some(heard_at) {
            // Something came: whatever was asked is answered.
            (self.spell, self.open, self.misses) = (Some(heard_at), false, 0);
        }
        let mut quick = busy;
        if let Some(last) = &mut self.last {
            if let Some((nonce, at)) = proven
                && nonce == last.nonce
                && last.said.is_none()
            {
                last.said = Some(at);
            }
            let pace = last.pace();
            if self.open {
                match last.said {
                    Some(said) if listed && now >= said + pace.grace => {
                        self.misses += 1;
                        if self.misses >= MISSES {
                            return Step::Unproven;
                        }
                        self.open = false;
                    }
                    None if now >= last.at + pace.answer => self.open = false,
                    _ => return Step::Wait,
                }
            }
            let free = last.said.map_or(last.at + pace.answer, |said| said + every);
            if now < free {
                return Step::Wait;
            }
            // What follows a busy pair's miss goes at its pace, busy or not.
            quick |= self.misses > 0 && last.busy;
        }
        let pace = if quick { BUSY } else { AT_REST };
        if now < heard_at + pace.quiet {
            return Step::Wait;
        }
        let nonce = self.last.map_or(1, |last| last.nonce.wrapping_add(1));
        self.last = Some(Request {
            nonce,
            at: now,
            busy: quick,
            said: None,
        });
        self.open = true;
        Step::Ask(nonce)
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
        let t0 = Instant::now();
        let n = sort_out(&mut datagrams, &inbox, t0);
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
        let mut packets = vec![packet(4), Signal::Proven(9).encode(), packet(5)];
        assert_eq!(sort_out(&mut packets, &inbox, t0 + TICK), 2);
        assert_eq!(packets[..2], [packet(4), packet(5)]);
        // With when it came; a request can be taken on its own.
        sort_out(&mut [Signal::Ask(3).encode()], &inbox, t0 + TICK);
        assert_eq!(inbox.take_ask(), Some(3));
        assert_eq!(inbox.take_ask(), None);
        assert_eq!(inbox.take().proven, Some((9, t0 + TICK)));
    }

    /// How a peer of this version answers: at most every [`ANSWER_EVERY`].
    const NOW: Duration = ANSWER_EVERY;
    /// And one of version 1.
    const V1: Duration = Duration::from_millis(500);

    /// Steps `probe` every tick from `from` until `to`, with the peer last
    /// heard from at `heard_at`, the pair `busy` or not, answering each
    /// request once `answer` after it; returns each step that was not
    /// [`Step::Wait`], and when, up to the first [`Step::Unproven`].
    fn run(
        probe: &mut Probe,
        (heard_at, busy): (Instant, bool),
        from: Instant,
        to: Instant,
        answer: Option<Duration>,
        every: Duration,
    ) -> Vec<(Duration, Step)> {
        let mut steps = vec![];
        let mut answering: Option<(Instant, u32)> = None;
        let mut now = from;
        while now < to {
            let proven = match answering {
                Some((at, nonce)) if now >= at => {
                    answering = None;
                    Some((nonce, now))
                }
                _ => None,
            };
            let step = probe.step(heard_at, busy, true, proven, every, now);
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
        let quiet = AT_REST.quiet;
        let steps = run(&mut probe, (t0, false), t0, t0 + quiet + TICK, None, NOW);
        assert_eq!(steps, [(quiet, Step::Ask(1))]);
        // Anything that comes answers it, and the quiet starts again.
        let heard = t0 + quiet + TICK;
        let end = heard + quiet + TICK;
        let steps = run(&mut probe, (heard, false), heard, end, None, NOW);
        assert_eq!(steps, [(quiet, Step::Ask(2))]);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn two_answered_requests_without_traffic_mean_unproven() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let said = 2 * TICK;
        let end = t0 + Duration::from_secs(15);
        let steps = run(&mut probe, (t0, false), t0, end, Some(said), V1);
        // Asked at its quiet; answered a moment later and nothing came
        // within its grace: asked again at once; the same again, and that is
        // the end.
        let (quiet, grace) = (AT_REST.quiet, AT_REST.grace);
        let again = quiet + said + grace;
        assert_eq!(
            steps,
            [
                (quiet, Step::Ask(1)),
                (again, Step::Ask(2)),
                (again + said + grace, Step::Unproven)
            ]
        );
        assert!(again + said + grace < Duration::from_secs(6));
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn busy_peers_are_asked_within_a_second() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let end = t0 + Duration::from_secs(5);
        let steps = run(&mut probe, (t0, true), t0, end, Some(TICK), NOW);
        let (quiet, grace) = (BUSY.quiet, BUSY.grace);
        let again = quiet + TICK + grace;
        assert_eq!(
            steps,
            [
                (quiet, Step::Ask(1)),
                (again, Step::Ask(2)),
                (again + TICK + grace, Step::Unproven)
            ]
        );
        // A peer of version 1 is given time to answer again.
        let mut probe = Probe::default();
        let steps = run(&mut probe, (t0, true), t0, end, Some(TICK), V1);
        let again = quiet + TICK + V1;
        assert_eq!(steps[1], (again, Step::Ask(2)));
        assert_eq!(steps[2], (again + TICK + grace, Step::Unproven));
        // Once a busy pair's request is missed, the next keeps its pace,
        // however quiet the pair has gone meanwhile.
        let mut probe = Probe::default();
        let steps = run(&mut probe, (t0, true), t0, t0 + again, Some(TICK), V1);
        assert_eq!(steps, [(quiet, Step::Ask(1))]);
        let end = t0 + Duration::from_secs(5);
        let steps = run(&mut probe, (t0, false), t0 + again, end, Some(TICK), V1);
        assert_eq!(steps[0], (Duration::ZERO, Step::Ask(2)));
        assert_eq!(steps[1], (TICK + grace, Step::Unproven));
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unanswered_requests_decide_nothing() {
        // A peer whose mesh never answers (an older version, or iroh down) is
        // asked once each `answer`, and never found unproven: the passive
        // bound decides.
        let t0 = Instant::now();
        let end = t0 + Duration::from_secs(15);
        let mut probe = Probe::default();
        let steps = run(&mut probe, (t0, false), t0, end, None, NOW);
        assert!(steps.iter().all(|(_, s)| matches!(s, Step::Ask(_))));
        let at: Vec<_> = steps.iter().map(|(at, _)| at.as_secs_f64()).collect();
        assert_eq!(at, [3.0, 5.0, 7.0, 9.0, 11.0, 13.0]);
        let mut probe = Probe::default();
        let steps = run(
            &mut probe,
            (t0, true),
            t0,
            t0 + Duration::from_secs(4),
            None,
            NOW,
        );
        let at: Vec<_> = steps.iter().map(|(at, _)| *at).collect();
        let each = [0, 1, 2, 3].map(|s| Duration::from_secs(s) + BUSY.quiet);
        assert_eq!(at, each);
        // A miss is forgotten once anything comes.
        let mut probe = Probe::default();
        let five = t0 + Duration::from_secs(5);
        let steps = run(&mut probe, (t0, false), t0, five, Some(TICK), NOW);
        assert_eq!(steps.last().unwrap().1, Step::Ask(2));
        let end = five + AT_REST.quiet + TICK;
        let steps = run(&mut probe, (five, false), five, end, Some(TICK), NOW);
        assert_eq!(steps, [(AT_REST.quiet, Step::Ask(3))]);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn a_lost_answer_only_delays_the_next_miss() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let quiet = t0 + BUSY.quiet;
        assert_eq!(probe.step(t0, true, true, None, NOW, quiet), Step::Ask(1));
        let said = quiet + TICK;
        assert_eq!(
            probe.step(t0, true, true, Some((1, said)), NOW, said),
            Step::Wait
        );
        let missed = said + BUSY.grace;
        assert_eq!(probe.step(t0, true, true, None, NOW, missed), Step::Ask(2));
        // The answer to the second is lost: nothing is decided until it has
        // had its time, and then the third goes, with the first miss kept.
        let lost = missed + BUSY.answer;
        assert_eq!(
            probe.step(t0, true, true, None, NOW, lost - TICK),
            Step::Wait
        );
        assert_eq!(probe.step(t0, true, true, None, NOW, lost), Step::Ask(3));
        let late = lost + TICK;
        assert_eq!(
            probe.step(t0, true, true, Some((2, late)), NOW, late),
            Step::Wait
        );
        let said = late + TICK;
        assert_eq!(
            probe.step(t0, true, true, Some((3, said)), NOW, said),
            Step::Wait
        );
        let end = said + BUSY.grace;
        assert_eq!(probe.step(t0, true, true, None, NOW, end), Step::Unproven);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn busy_asks_are_at_least_300_ms_apart() {
        // One-way traffic: the peer sends nothing but the keepalive each
        // request has it send, which comes before or after its answer.
        let t0 = Instant::now();
        let cases = [(1, 1, NOW), (2, 1, NOW), (1, 5, NOW), (1, 1, V1)];
        for (keepalive, answer, every) in cases {
            let mut probe = Probe::default();
            let (mut heard, mut asks) = (t0, vec![]);
            let (mut coming, mut answering) = (None, None);
            let mut now = t0;
            while now < t0 + Duration::from_secs(10) {
                if coming.is_some_and(|at| now >= at) {
                    (heard, coming) = (now, None);
                }
                let proven = answering
                    .filter(|&(_, at)| now >= at)
                    .map(|(nonce, _)| (nonce, now));
                if proven.is_some() {
                    answering = None;
                }
                match probe.step(heard, true, true, proven, every, now) {
                    Step::Ask(nonce) => {
                        asks.push(now);
                        coming = Some(now + keepalive * TICK);
                        answering = Some((nonce, now + answer * TICK));
                    }
                    Step::Unproven => panic!("unproven at {:?}", now - t0),
                    Step::Wait => {}
                }
                now += TICK;
            }
            let least = asks.windows(2).map(|w| w[1] - w[0]).min().unwrap();
            let case = format!("{keepalive} {answer} {every:?}: {least:?}");
            // The quiet starts at the first look that sees the keepalive.
            let floor = (BUSY.quiet + TICK).max(every);
            assert!(
                least >= floor && floor >= Duration::from_millis(300),
                "{case}"
            );
            assert!(asks.len() >= 14, "{case}: {}", asks.len());
        }
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn proven_waits_for_the_keepalive_to_leave() {
        let t0 = Instant::now();
        let mut owed = Owed::new(7, 1000, t0);
        assert!(owed.fresh);
        // Nothing sent since, or no reading: wait, and stop being fresh.
        assert_eq!(owed.due(Some(1000), t0 + TICK), Due::Wait);
        assert!(!owed.fresh);
        assert_eq!(owed.due(None, t0 + 2 * TICK), Due::Wait);
        // Anything sent since says so.
        assert_eq!(owed.due(Some(1032), t0 + 3 * TICK), Due::Say(7));
        // No asker waits past its longest answer time.
        let mut late = Owed::new(8, 1000, t0);
        let gone = t0 + AT_REST.answer;
        assert_eq!(late.due(Some(1000), gone - TICK), Due::Wait);
        assert_eq!(late.due(Some(1000), gone), Due::Forget);
        assert!(BUSY.answer <= AT_REST.answer);
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn readings_without_the_peer_decide_nothing() {
        let t0 = Instant::now();
        let mut probe = Probe::default();
        let quiet = t0 + AT_REST.quiet;
        assert_eq!(probe.step(t0, false, true, None, NOW, quiet), Step::Ask(1));
        let said = quiet + TICK;
        let proven = Some((1, said));
        assert_eq!(probe.step(t0, false, true, proven, NOW, said), Step::Wait);
        // A reading that did not list the peer cannot show that nothing came.
        let graced = said + AT_REST.grace;
        assert_eq!(probe.step(t0, false, false, None, NOW, graced), Step::Wait);
        assert_eq!(probe.step(t0, false, true, None, NOW, graced), Step::Ask(2));
        // An answer to another request is none to this one.
        let mut other = Probe::default();
        other.step(t0, false, true, None, NOW, quiet);
        other.step(t0, false, true, Some((7, said)), NOW, said);
        assert_eq!(other.step(t0, false, true, None, NOW, graced), Step::Wait);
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
        assert!(!retell.due(true, t0 + AT_REST.quiet));
        // A pair that is not held off is owed nothing, however soon after.
        retell.start(t0);
        assert!(!retell.due(false, t0 + RETELL_EVERY));
        assert!(!retell.due(true, t0 + 2 * RETELL_EVERY));
        assert!(!Retell::default().due(true, t0 + AT_REST.quiet));
    }

    #[test]
    fn the_bounds_sit_inside_the_passive_one() {
        use crate::mesh::switch::{KEEPALIVE, SILENCE};
        // At rest, asked only once held back past two keepalives; however
        // slowly the peer says it answered, unproven before SILENCE; busy,
        // before a pair at rest would be asked at all.
        assert!(AT_REST.quiet > 2 * Duration::from_secs(KEEPALIVE.into()));
        let longest = |p: Pace| p.quiet + u32::from(MISSES) * (p.answer + p.grace);
        assert!(longest(AT_REST) < SILENCE);
        assert!(longest(BUSY) < AT_REST.quiet);
        // Data that crossed just before the quiet began makes it a busy
        // pair's; a pair whose traffic ended is at rest again before it
        // would be asked at rest.
        assert!(RECENT >= BUSY.quiet && RECENT < AT_REST.quiet);
        // WireGuard's own messages in one look are not data.
        const { assert!(CHATTER >= 148 + 2 * 32) };
        // A peer of this version answers sooner than it is asked again.
        assert_eq!(answers_every(2), ANSWER_EVERY);
        assert!(answers_every(1) > ANSWER_EVERY);
        assert!(ANSWER_EVERY < BUSY.grace.min(BUSY.quiet));
        // The repeats of Left are all sent before a peer at rest that missed
        // them would ask.
        assert!(RETELL_EVERY * (u32::from(RETELL) + 1) < AT_REST.quiet);
    }
}
