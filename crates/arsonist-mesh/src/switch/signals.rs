//! The pair's signals over iroh: answering the peer's requests to prove
//! the path, and telling it this host left (see [`crate::mesh::liveness`]).

use std::time::{Duration, Instant};

use super::pair::{Current, Pair, sent_to};
use super::state::{State, Told};
use super::{KEEPALIVE, RETRY, Switch};
use crate::mesh::liveness::{ANSWER_EVERY, Due, Owed, Signal};

impl Switch {
    /// Answers the requests to prove the path that came since the last
    /// look, without waiting for the next: says `proven` where WireGuard has
    /// sent the keepalive an earlier poll had it send, reading the device
    /// for that alone, and has WireGuard send one for each new request.
    pub(super) fn answer_asks(&self, pairs: &mut [Pair], now: Instant) {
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

    /// What the peer said since the last look, once any request of its to
    /// prove the path is answered.
    // [spec:ars:req:network.wireguard]
    pub(super) fn told(
        &self,
        peer: usize,
        pair: &mut Pair,
        current: &Current,
        now: Instant,
    ) -> Told {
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
    pub(super) fn settle(
        &self,
        pair: &mut Pair,
        current: &Current,
        sent: Option<u64>,
        now: Instant,
    ) {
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
}

/// Sends `signal` on the peer's connection, if it takes signals. A send
/// that fails is a signal lost, which [`crate::mesh::liveness`] allows for.
pub(super) fn signal(current: &Current, signal: Signal) {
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
pub(super) fn hold_of(state: State, now: Instant) -> Duration {
    match state {
        State::HeldOff { until } => until.saturating_duration_since(now),
        _ => Duration::ZERO,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, ensure};

    use super::*;
    use crate::mesh::switch::Why;

    // [spec:ars:req:network.wireguard/test]
    #[test]
    fn a_peer_cannot_churn_this_hosts_routes() -> Result<()> {
        struct Holds {
            twelve: Duration,
            hour: Duration,
            none: Duration,
            again: Duration,
            after_retry: Duration,
            unproven: String,
        }
        fn holds() -> Holds {
            let now = Instant::now();
            Holds {
                // As long as it holds off, never longer than RETRY...
                twelve: held_for(Duration::from_secs(12), None, now),
                hour: held_for(Duration::from_secs(3600), None, now),
                none: held_for(Duration::ZERO, None, now),
                // ...and all of RETRY when it took the pair out within the
                // last RETRY.
                again: held_for(Duration::ZERO, Some(now - RETRY / 2), now),
                after_retry: held_for(Duration::ZERO, Some(now - RETRY), now),
                unproven: Why::Unproven.to_string(),
            }
        }
        fn check(
            Holds {
                twelve,
                hour,
                none,
                again,
                after_retry,
                unproven,
            }: Holds,
        ) -> Result<()> {
            ensure!(twelve == Duration::from_secs(12), "{twelve:?}");
            ensure!(hour == RETRY, "{hour:?}");
            ensure!(none == Duration::ZERO, "{none:?}");
            ensure!(again == RETRY, "{again:?}");
            ensure!(after_retry == Duration::ZERO, "{after_retry:?}");
            let said = "nothing came over WireGuard when it was asked to send, 2 times in a row";
            ensure!(unproven == said, "{unproven}");
            Ok(())
        }
        check(holds())
    }
}
