//! What the switch's tests share: pairs in the states they start from,
//! what the device and the peer say, and a carrying pair run look by look.

use std::time::{Duration, Instant};

use super::TICK;
use super::state::{Action, Direct, Heard, State, Told, Why, next};

/// What a peer of an older version says: nothing.
pub(super) const OLDER: Told = Told {
    liveness: 0,
    later: false,
    proven: None,
    left: None,
};

pub(super) fn direct(endpoint: &str, mtu: u32) -> Result<Direct, Why> {
    Ok(Direct {
        endpoint: endpoint.parse().unwrap(),
        mtu,
    })
}

pub(super) const PEER: &str = "192.168.70.2:7844";

pub(super) fn heard(rx_bytes: u64, handshake: Option<u64>) -> Option<Heard> {
    sent(rx_bytes, 0, handshake)
}

pub(super) fn sent(rx_bytes: u64, tx_bytes: u64, handshake: Option<u64>) -> Option<Heard> {
    Some(Heard {
        rx_bytes,
        tx_bytes,
        last_handshake: handshake.map(Duration::from_secs),
    })
}

/// The state of a pair WireGuard has carried since `t0`.
pub(super) fn carrying(t0: Instant) -> State {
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

/// What a peer that takes signals says: `proven` and `left`.
pub(super) fn told(proven: Option<(u32, Instant)>, left: Option<Duration>) -> Told {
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
pub(super) fn probed(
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
