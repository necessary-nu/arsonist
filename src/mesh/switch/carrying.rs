//! A pair WireGuard carries: what the device's readings and the peer's
//! answers make of it each look, through [`super::next`].

use std::net::SocketAddr;
use std::time::Instant;

use super::state::{Action, Direct, Heard, State, Told, Why, held, left};
use super::{SILENCE, STALE};
use crate::mesh::liveness::{CHATTER, Probe, RECENT, Step, answers_every};

/// The fields of [`State::Carrying`].
#[derive(Clone, Copy)]
pub(super) struct Carried {
    pub(super) endpoint: SocketAddr,
    pub(super) mtu: u32,
    pub(super) heard: Heard,
    pub(super) heard_at: Instant,
    pub(super) handshake_at: Instant,
    pub(super) listed_at: Instant,
    pub(super) moved_at: Option<Instant>,
    pub(super) probe: Probe,
}

impl Carried {
    pub(super) fn state(self) -> State {
        State::Carrying {
            endpoint: self.endpoint,
            mtu: self.mtu,
            heard: self.heard,
            heard_at: self.heard_at,
            handshake_at: self.handshake_at,
            listed_at: self.listed_at,
            moved_at: self.moved_at,
            probe: self.probe,
        }
    }

    /// A pair WireGuard carries: kept while WireGuard brings what it
    /// should and the path qualifies, its endpoint and route MTU following
    /// the path, and the peer asked to prove the path when it goes quiet.
    pub(super) fn next(
        mut self,
        path: Result<Direct, Why>,
        heard: Option<Heard>,
        told: Told,
        now: Instant,
    ) -> (State, Action) {
        let d = match path {
            Ok(d) => d,
            Err(why) => return (State::Carriage, Action::Fallback(why)),
        };
        if told.left.is_some() {
            return (left(told, now), Action::Fallback(Why::Left));
        }
        let listed = heard.is_some();
        if let Err(why) = self.read(heard, now) {
            return (held(now), Action::Fallback(why));
        }
        if d.endpoint != self.endpoint {
            self.endpoint = d.endpoint;
            return (self.state(), Action::Configure(d.endpoint));
        }
        if d.mtu != self.mtu {
            self.mtu = d.mtu;
            return (self.state(), Action::Route(d.mtu));
        }
        if told.liveness == 0 {
            return (self.state(), Action::None);
        }
        // Busy: data crossed after the peer was last heard from, or just
        // before.
        let busy = self.moved_at.is_some_and(|at| at + RECENT >= self.heard_at);
        let every = answers_every(told.liveness);
        let step = self
            .probe
            .step(self.heard_at, busy, listed, told.proven, every, now);
        match step {
            Step::Unproven => (held(now), Action::Fallback(Why::Unproven)),
            Step::Ask(nonce) => (self.state(), Action::Ask(nonce)),
            Step::Wait => (self.state(), Action::None),
        }
    }

    /// Takes in what the device says of the peer (`heard`), or why it
    /// shows WireGuard no longer carries the pair.
    fn read(&mut self, heard: Option<Heard>, now: Instant) -> Result<(), Why> {
        // No reading, or one that does not list the peer, decides
        // nothing until that has gone on for SILENCE: the counters only
        // grow, so the next reading that lists it shows whether
        // anything came meanwhile.
        let listed = heard.is_some();
        if !listed && now >= self.listed_at + SILENCE {
            return Err(Why::Unlisted);
        }
        let (last, heard) = (self.heard, heard.unwrap_or(self.heard));
        let renewed = |changed: bool, at| if changed { now } else { at };
        self.heard_at = renewed(heard.rx_bytes != last.rx_bytes, self.heard_at);
        self.handshake_at = renewed(
            heard.last_handshake != last.last_handshake,
            self.handshake_at,
        );
        self.listed_at = renewed(listed, self.listed_at);
        let data = |new: u64, old: u64| new.saturating_sub(old) > CHATTER;
        if data(heard.rx_bytes, last.rx_bytes) || data(heard.tx_bytes, last.tx_bytes) {
            self.moved_at = Some(now);
        }
        self.heard = heard;
        if listed && now >= self.heard_at + SILENCE {
            return Err(Why::Silent);
        }
        if listed && now >= self.handshake_at + STALE {
            return Err(Why::Stale);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::{Context, Result, ensure};

    use super::super::testing::{OLDER, PEER, carrying, direct, heard, probed, told};
    use super::super::{RETRY, TICK, next};
    use super::*;
    use crate::mesh::wireguard::KEEPALIVE_TIMEOUT;

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn silence_or_stale_handshakes_fall_back() -> Result<()> {
        struct Seen {
            t0: Instant,
            kept: Vec<(u64, Instant, State, Action)>,
            stale: (State, Action),
            renewed: Action,
            quiet: Action,
            silent: Action,
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            // Keepalives each second keep it.
            let mut state = carrying(t0);
            let mut kept = vec![];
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
                kept.push((s, now, state, action));
            }
            // ...until no handshake has completed for STALE.
            let at = t0 + STALE;
            let stale = next(
                state,
                direct(PEER, 8920),
                heard(100_000, Some(100)),
                OLDER,
                at,
            );

            // A renewed handshake keeps it past that.
            let (state, _) = next(
                carrying(t0),
                direct(PEER, 8920),
                heard(200, Some(220)),
                OLDER,
                t0 + STALE - TICK,
            );
            let renewed = next(state, direct(PEER, 8920), heard(300, Some(220)), OLDER, at).1;

            // A peer that only receives sends nothing until KEEPALIVE_TIMEOUT.
            let quiet_at = t0 + KEEPALIVE_TIMEOUT + Duration::from_secs(1);
            let (state, quiet) = next(
                carrying(t0),
                direct(PEER, 8920),
                heard(148, Some(100)),
                OLDER,
                quiet_at,
            );
            let silent = next(
                state,
                direct(PEER, 8920),
                heard(148, Some(100)),
                OLDER,
                t0 + SILENCE,
            )
            .1;
            Seen {
                t0,
                kept,
                stale,
                renewed,
                quiet,
                silent,
            }
        }
        fn check(
            Seen {
                t0,
                kept,
                stale,
                renewed,
                quiet,
                silent,
            }: Seen,
        ) -> Result<()> {
            for (s, now, state, action) in kept {
                ensure!(action == Action::None, "{s} s");
                let renewed = matches!(state, State::Carrying { heard_at, .. } if heard_at == now);
                ensure!(renewed, "{s} s: {state:?}");
            }
            ensure!(stale.1 == Action::Fallback(Why::Stale), "{stale:?}");
            let until = t0 + STALE + RETRY;
            ensure!(stale.0 == State::HeldOff { until }, "{stale:?}");
            ensure!(renewed == Action::None, "{renewed:?}");
            ensure!(quiet == Action::None, "{quiet:?}");
            ensure!(silent == Action::Fallback(Why::Silent), "{silent:?}");
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn unlisted_peers_are_not_silence_by_themselves() -> Result<()> {
        struct Seen {
            t1: Instant,
            unlisted: Action,
            came: Action,
            quiet: Action,
            gone: (State, Action),
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let path = direct(PEER, 8920);
            // Last heard from at t0, last listed at t1.
            let t1 = t0 + Duration::from_secs(10);
            let (state, _) = next(carrying(t0), path, heard(148, Some(100)), OLDER, t1);
            let (state, unlisted) = next(state, path, None, OLDER, t0 + SILENCE);
            // Listed again, its counter shows whether anything came meanwhile.
            let later = t0 + SILENCE + TICK;
            let (_, came) = next(state, path, heard(212, Some(100)), OLDER, later);
            let (_, quiet) = next(state, path, heard(148, Some(100)), OLDER, later);
            // Unlisted for SILENCE, the pair cannot be watched: back it goes.
            let gone = next(state, path, None, OLDER, t1 + SILENCE);
            Seen {
                t1,
                unlisted,
                came,
                quiet,
                gone,
            }
        }
        fn check(
            Seen {
                t1,
                unlisted,
                came,
                quiet,
                gone,
            }: Seen,
        ) -> Result<()> {
            ensure!(unlisted == Action::None, "{unlisted:?}");
            ensure!(came == Action::None, "{came:?}");
            ensure!(quiet == Action::Fallback(Why::Silent), "{quiet:?}");
            ensure!(gone.1 == Action::Fallback(Why::Unlisted), "{gone:?}");
            let until = t1 + SILENCE + RETRY;
            ensure!(gone.0 == State::HeldOff { until }, "{gone:?}");
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn endpoints_and_route_mtus_follow_the_path() -> Result<()> {
        const MOVED: &str = "192.168.71.2:7844";
        struct Seen {
            t0: Instant,
            moved: Action,
            rerouted: (State, Action),
            confirming: (State, Action),
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let (state, moved) = next(
                carrying(t0),
                direct(MOVED, 4000),
                heard(200, Some(100)),
                OLDER,
                t0 + TICK,
            );
            let rerouted = next(
                state,
                direct(MOVED, 4000),
                heard(300, Some(100)),
                OLDER,
                t0 + 2 * TICK,
            );
            // While confirming, a move configures the new endpoint, on the
            // same deadline.
            let confirming = State::Confirming {
                since: t0,
                endpoint: PEER.parse().unwrap(),
            };
            let confirming = next(confirming, direct(MOVED, 8920), None, OLDER, t0 + TICK);
            Seen {
                t0,
                moved,
                rerouted,
                confirming,
            }
        }
        fn check(
            Seen {
                t0,
                moved,
                rerouted,
                confirming,
            }: Seen,
        ) -> Result<()> {
            let endpoint = MOVED.parse()?;
            ensure!(moved == Action::Configure(endpoint), "{moved:?}");
            ensure!(rerouted.1 == Action::Route(4000), "{rerouted:?}");
            ensure!(
                matches!(rerouted.0, State::Carrying { mtu: 4000, .. }),
                "{rerouted:?}"
            );
            ensure!(
                confirming.1 == Action::Configure(endpoint),
                "{confirming:?}"
            );
            let since = t0;
            ensure!(
                confirming.0 == State::Confirming { since, endpoint },
                "{confirming:?}"
            );
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn quiet_peers_that_answer_stay_in_wireguard() -> Result<()> {
        fn done() -> Vec<(Duration, Action)> {
            probed(Instant::now(), 60, true, |_| (0, 0))
        }
        fn check(done: Vec<(Duration, Action)>) -> Result<()> {
            // Asked each time it has been quiet for 3 s, answered a tick later,
            // and never taken out, where the passive bound alone would let it be
            // quiet for 15 s each time.
            ensure!(
                done.iter().all(|(_, a)| matches!(a, Action::Ask(_))),
                "{done:?}"
            );
            ensure!(
                done[0].0 == crate::mesh::liveness::AT_REST.quiet,
                "{done:?}"
            );
            let paced = done
                .windows(2)
                .all(|w| w[1].0 - w[0].0 == Duration::from_millis(3100));
            ensure!(paced, "{done:?}");
            ensure!(done.len() == 19, "{}", done.len());
            Ok(())
        }
        check(done())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn peers_silent_when_asked_fall_back_in_seconds() -> Result<()> {
        struct Seen {
            done: Vec<(Duration, Action)>,
            passive: (Duration, Action),
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let done = probed(t0, 60, false, |_| (0, 0));
            // A peer that never says it answered is left to the passive bound.
            let mut state = carrying(t0);
            let mut action = Action::None;
            let mut now = t0;
            while action != Action::Fallback(Why::Silent) && now < t0 + SILENCE {
                now += TICK;
                (state, action) = next(
                    state,
                    direct(PEER, 8920),
                    heard(148, Some(100)),
                    told(None, None),
                    now,
                );
            }
            Seen {
                done,
                passive: (now - t0, action),
            }
        }
        fn check(Seen { done, passive }: Seen) -> Result<()> {
            let (at, last) = *done.last().context("nothing was done")?;
            ensure!(last == Action::Fallback(Why::Unproven), "{done:?}");
            ensure!(done.len() == 3, "{done:?}");
            ensure!(at < Duration::from_secs(6), "{at:?}");
            ensure!(
                passive == (SILENCE, Action::Fallback(Why::Silent)),
                "{passive:?}"
            );
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn busy_pairs_cut_off_leave_within_a_second() -> Result<()> {
        const SECOND: Duration = Duration::from_secs(2);
        fn runs() -> Vec<(bool, Vec<(Duration, Action)>)> {
            let t0 = Instant::now();
            // About 1000 packets a second each way, until nothing more comes at
            // 2 s; asked 200 ms later and answered a tick after each request,
            // with nothing following within 300 ms, twice.
            let runs = [true, false].map(|sends| {
                let traffic = |at| match at <= SECOND {
                    true => (9600, 9600),
                    false => (0, if sends { 9600 } else { 0 }),
                };
                (sends, probed(t0, 10, false, traffic))
            });
            runs.to_vec()
        }
        fn check(runs: Vec<(bool, Vec<(Duration, Action)>)>) -> Result<()> {
            let at = |ms| SECOND + Duration::from_millis(ms);
            let expected = [
                (at(200), Action::Ask(1)),
                (at(600), Action::Ask(2)),
                (at(1000), Action::Fallback(Why::Unproven)),
            ];
            for (sends, done) in runs {
                ensure!(done == expected, "{sends}: {done:?}");
            }
            Ok(())
        }
        check(runs())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn one_way_traffic_keeps_answered_pairs_in() -> Result<()> {
        struct Seen {
            sending: Vec<(Duration, Action)>,
            keepalives: Vec<(Duration, Action)>,
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            // This host sends, the peer only answers: asked over and over, at
            // most every 300 ms, and never taken out.
            let sending = probed(t0, 60, true, |_| (0, 9600));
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
            let keepalives = probed(t0, 60, true, keepalives);
            Seen {
                sending,
                keepalives,
            }
        }
        fn check(
            Seen {
                sending,
                keepalives,
            }: Seen,
        ) -> Result<()> {
            ensure!(
                sending.iter().all(|(_, a)| matches!(a, Action::Ask(_))),
                "{sending:?}"
            );
            ensure!(sending.len() > 100, "{}", sending.len());
            let gaps = sending.windows(2).map(|w| w[1].0 - w[0].0);
            let least = gaps.min().context("fewer than two requests")?;
            ensure!(least >= Duration::from_millis(300), "{least:?}");
            ensure!(
                keepalives[0].0 == crate::mesh::liveness::AT_REST.quiet,
                "{keepalives:?}"
            );
            ensure!(keepalives.len() == 19, "{}", keepalives.len());
            Ok(())
        }
        check(seen())
    }

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn a_peer_that_left_takes_the_pair_out() -> Result<()> {
        struct Seen {
            now: Instant,
            carried: (State, Action),
            carried_unheld: State,
            confirming: (State, Action),
            others: Vec<(State, Action)>,
            confirming_unheld: State,
        }
        fn seen() -> Seen {
            let t0 = Instant::now();
            let path = direct(PEER, 8920);
            let left = |hold| told(None, Some(hold));
            let now = t0 + TICK;
            let carried = next(carrying(t0), path, heard(148, Some(100)), left(RETRY), now);
            let (carried_unheld, _) = next(
                carrying(t0),
                path,
                heard(148, Some(100)),
                left(Duration::ZERO),
                now,
            );
            // A pair being set up is taken out too, so that the two try again
            // together; one on the carriage stays there, and none is moved in.
            let since = State::Confirming {
                since: t0,
                endpoint: PEER.parse().unwrap(),
            };
            let confirming = next(since, path, heard(0, None), left(RETRY), now);
            let held = State::HeldOff { until: now + RETRY };
            let mut others = vec![];
            for state in [State::Carriage, held] {
                for hold in [RETRY, Duration::ZERO] {
                    others.push(next(state, path, heard(0, None), left(hold), now));
                }
            }
            let (confirming_unheld, _) = next(
                since,
                path,
                heard(148, Some(100)),
                left(Duration::ZERO),
                now,
            );
            Seen {
                now,
                carried,
                carried_unheld,
                confirming,
                others,
                confirming_unheld,
            }
        }
        fn check(
            Seen {
                now,
                carried,
                carried_unheld,
                confirming,
                others,
                confirming_unheld,
            }: Seen,
        ) -> Result<()> {
            let held = State::HeldOff { until: now + RETRY };
            ensure!(
                carried == (held, Action::Fallback(Why::Left)),
                "{carried:?}"
            );
            ensure!(carried_unheld == State::Carriage, "{carried_unheld:?}");
            ensure!(
                confirming == (held, Action::Fallback(Why::Left)),
                "{confirming:?}"
            );
            for (after, action) in others {
                ensure!(!matches!(after, State::Carrying { .. }), "{after:?}");
                ensure!(
                    matches!(action, Action::None | Action::Configure(_)),
                    "{action:?}"
                );
            }
            ensure!(
                confirming_unheld == State::Carriage,
                "{confirming_unheld:?}"
            );
            Ok(())
        }
        check(seen())
    }
}
