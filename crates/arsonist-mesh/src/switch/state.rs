//! A pair's state, and what moves it: [`next`] decides, from what the
//! path, the device and the peer say, where the pair goes and what to do
//! to the device and the routes.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::carrying::Carried;
use super::{CONFIRM, RETRY, SILENCE, STAGGER, STALE};
use crate::mesh::liveness::{MISSES, Probe};
use crate::mesh::wireguard::DEVICE;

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
    /// The version of [`crate::mesh::liveness`]'s signals it takes: a peer of an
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
    match state {
        State::HeldOff { until } if now < until => (state, Action::None),
        State::HeldOff { .. } => (State::Carriage, Action::None),
        State::Carriage | State::Waiting { .. } => qualify(state, path, told, now),
        State::Confirming { since, endpoint } => confirm(since, endpoint, path, heard, told, now),
        State::Carrying {
            endpoint,
            mtu,
            heard: last,
            heard_at,
            handshake_at,
            listed_at,
            moved_at,
            probe,
        } => {
            let pair = Carried {
                endpoint,
                mtu,
                heard: last,
                heard_at,
                handshake_at,
                listed_at,
                moved_at,
                probe,
            };
            pair.next(path, heard, told, now)
        }
    }
}

/// A pair on the carriage, or waiting for its peer to set it up first:
/// set up once the path qualifies and the wait is over.
fn qualify(state: State, path: Result<Direct, Why>, told: Told, now: Instant) -> (State, Action) {
    match path {
        Ok(_) if told.later && state == State::Carriage => (
            State::Waiting {
                until: now + STAGGER,
            },
            Action::None,
        ),
        Ok(_) if matches!(state, State::Waiting { until } if now < until) => (state, Action::None),
        Ok(d) => (
            State::Confirming {
                since: now,
                endpoint: d.endpoint,
            },
            Action::Configure(d.endpoint),
        ),
        Err(_) => (State::Carriage, Action::None),
    }
}

/// A pair whose peer is configured: carried once a handshake completes,
/// held off if none does within [`CONFIRM`].
fn confirm(
    since: Instant,
    endpoint: SocketAddr,
    path: Result<Direct, Why>,
    heard: Option<Heard>,
    told: Told,
    now: Instant,
) -> (State, Action) {
    if told.left.is_some() && path.is_ok() {
        return (left(told, now), Action::Fallback(Why::Left));
    }
    let d = match path {
        Ok(d) => d,
        Err(why) => return (State::Carriage, Action::Fallback(why)),
    };
    if d.endpoint != endpoint {
        let state = State::Confirming {
            since,
            endpoint: d.endpoint,
        };
        return (state, Action::Configure(d.endpoint));
    }
    match heard {
        Some(heard) if heard.last_handshake.is_some() => {
            let pair = Carried {
                endpoint,
                mtu: d.mtu,
                heard,
                heard_at: now,
                handshake_at: now,
                listed_at: now,
                moved_at: None,
                probe: Probe::default(),
            };
            (pair.state(), Action::Route(d.mtu))
        }
        _ if now >= since + CONFIRM => (held(now), Action::Fallback(Why::NoHandshake)),
        _ => (State::Confirming { since, endpoint }, Action::None),
    }
}

/// Where a pair WireGuard failed goes: held off for [`RETRY`].
pub(super) fn held(now: Instant) -> State {
    State::HeldOff { until: now + RETRY }
}

/// Where a pair goes when its peer says it left: held off as long as the
/// peer said.
pub(super) fn left(told: Told, now: Instant) -> State {
    match told.left {
        Some(hold) if !hold.is_zero() => State::HeldOff { until: now + hold },
        _ => State::Carriage,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, ensure};

    use super::super::TICK;
    use super::super::testing::{OLDER, PEER, carrying, direct, heard};
    use super::*;
    use crate::mesh::wireguard::KEEPALIVE_TIMEOUT;

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn routes_move_only_after_a_handshake() -> Result<()> {
        struct Seen {
            configured: Action,
            unanswered: (State, Action),
            answered: (State, Action),
            unqualified: Vec<(State, Action)>,
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let (state, configured) = next(State::Carriage, direct(PEER, 8920), None, OLDER, t0);
            // Configured, not yet answered: the carriage still carries the pair.
            let half = t0 + CONFIRM / 2;
            let unanswered = next(state, direct(PEER, 8920), heard(0, None), OLDER, half);
            let (state, _) = unanswered;
            let answered = next(state, direct(PEER, 8920), heard(92, Some(7)), OLDER, half);
            // Paths that do not qualify are never tried.
            let whys = [
                Why::NotDirect,
                Why::Narrow(1472),
                Why::NoWireGuard,
                Why::Gone,
            ];
            let unqualified = whys.map(|why| next(State::Carriage, Err(why), None, OLDER, t0));
            Seen {
                configured,
                unanswered,
                answered,
                unqualified: unqualified.to_vec(),
            }
        }
        fn check(
            Seen {
                configured,
                unanswered,
                answered,
                unqualified,
            }: Seen,
        ) -> Result<()> {
            ensure!(
                configured == Action::Configure(PEER.parse()?),
                "{configured:?}"
            );
            ensure!(unanswered.1 == Action::None, "{unanswered:?}");
            ensure!(
                matches!(unanswered.0, State::Confirming { .. }),
                "{unanswered:?}"
            );
            ensure!(answered.1 == Action::Route(8920), "{answered:?}");
            ensure!(
                matches!(answered.0, State::Carrying { mtu: 8920, .. }),
                "{answered:?}"
            );
            for after in unqualified {
                ensure!(after == (State::Carriage, Action::None), "{after:?}");
            }
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unanswered_peers_stay_on_the_carriage_then_retry() -> Result<()> {
        struct Seen {
            t0: Instant,
            unanswered: (State, Action),
            held: Action,
            retried: State,
            configured: Action,
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let (state, _) = next(State::Carriage, direct(PEER, 8920), None, OLDER, t0);
            let unanswered = next(
                state,
                direct(PEER, 8920),
                heard(0, None),
                OLDER,
                t0 + CONFIRM,
            );
            let later = t0 + CONFIRM + RETRY;
            let (state, held) = next(unanswered.0, direct(PEER, 8920), None, OLDER, later - TICK);
            let (retried, _) = next(state, direct(PEER, 8920), None, OLDER, later);
            let (_, configured) = next(retried, direct(PEER, 8920), None, OLDER, later + TICK);
            Seen {
                t0,
                unanswered,
                held,
                retried,
                configured,
            }
        }
        fn check(
            Seen {
                t0,
                unanswered,
                held,
                retried,
                configured,
            }: Seen,
        ) -> Result<()> {
            let until = t0 + CONFIRM + RETRY;
            ensure!(
                unanswered.1 == Action::Fallback(Why::NoHandshake),
                "{unanswered:?}"
            );
            ensure!(unanswered.0 == State::HeldOff { until }, "{unanswered:?}");
            ensure!(held == Action::None, "{held:?}");
            ensure!(retried == State::Carriage, "{retried:?}");
            ensure!(
                configured == Action::Configure(PEER.parse()?),
                "{configured:?}"
            );
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unqualified_paths_fall_back_at_once() -> Result<()> {
        type Fell = (Why, (State, Action), (State, Action));
        fn fell() -> Vec<Fell> {
            let t0 = Instant::now();
            let confirming = State::Confirming {
                since: t0,
                endpoint: PEER.parse().unwrap(),
            };
            let whys = [Why::NotDirect, Why::Narrow(1400), Why::Gone];
            let fell = whys.map(|why| {
                let carried = next(
                    carrying(t0),
                    Err(why),
                    heard(148, Some(100)),
                    OLDER,
                    t0 + TICK,
                );
                // Not held off: it switches again as soon as the path
                // qualifies.
                let set_up = next(confirming, Err(why), None, OLDER, t0 + TICK);
                (why, carried, set_up)
            });
            fell.to_vec()
        }
        fn check(fell: Vec<Fell>) -> Result<()> {
            for (why, carried, set_up) in fell {
                let back = (State::Carriage, Action::Fallback(why));
                ensure!(carried == back, "{why:?}: {carried:?}");
                ensure!(set_up == back, "{why:?}: {set_up:?}");
            }
            Ok(())
        }
        check(fell())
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

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn the_greater_key_sets_the_pair_up_later() -> Result<()> {
        struct Seen {
            t0: Instant,
            first: (State, Action),
            waited: Action,
            set_up: (State, Action),
            stopped: (State, Action),
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let path = direct(PEER, 8920);
            let later = Told {
                later: true,
                ..OLDER
            };
            let first = next(State::Carriage, path, None, later, t0);
            let (state, waited) = next(first.0, path, None, later, t0 + STAGGER - TICK);
            let set_up = next(state, path, None, later, t0 + STAGGER);
            // A path that stops qualifying meanwhile ends the wait.
            let waiting = State::Waiting {
                until: t0 + STAGGER,
            };
            let stopped = next(waiting, Err(Why::NotDirect), None, later, t0);
            Seen {
                t0,
                first,
                waited,
                set_up,
                stopped,
            }
        }
        fn check(
            Seen {
                t0,
                first,
                waited,
                set_up,
                stopped,
            }: Seen,
        ) -> Result<()> {
            let waiting = State::Waiting {
                until: t0 + STAGGER,
            };
            ensure!(first == (waiting, Action::None), "{first:?}");
            ensure!(waited == Action::None, "{waited:?}");
            let (since, endpoint) = (t0 + STAGGER, PEER.parse()?);
            let confirming = State::Confirming { since, endpoint };
            ensure!(
                set_up == (confirming, Action::Configure(endpoint)),
                "{set_up:?}"
            );
            ensure!(stopped == (State::Carriage, Action::None), "{stopped:?}");
            ensure!(STAGGER < CONFIRM / 2);
            Ok(())
        }
        check(seen())
    }
}
