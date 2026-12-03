use std::sync::atomic::{AtomicUsize, Ordering};

use signature::{Signer, Verifier};
use ssh_agent_lib::{
    proto::{PublicCredential, Request, Response, SignRequest},
    ssh_encoding::{Decode, Encode},
    ssh_key::{Signature, private::Ed25519Keypair, public::KeyData},
};

use super::*;

#[derive(Default)]
struct Memory(AtomicUsize);

impl KeyStore for Memory {
    fn latest(&self) -> Result<(u64, [u8; 32])> {
        Ok((1, Ed25519Keypair::from_seed(&[1; 32]).public.0))
    }
    fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]> {
        ensure!(version == 1, "unexpected key version");
        self.0.fetch_add(1, Ordering::SeqCst);
        let signature: Signature = Ed25519Keypair::from_seed(&[1; 32]).try_sign(data)?;
        Ok(signature.as_bytes().try_into()?)
    }
    fn name(&self) -> String {
        "host-only-signing-authority".into()
    }
}

fn request() -> String {
    let mut bytes = vec![];
    Request::SignRequest(SignRequest {
        credential: PublicCredential::Key(KeyData::Ed25519(
            Ed25519Keypair::from_seed(&[1; 32]).public,
        )),
        data: b"boot-bound signature".to_vec(),
        flags: 0,
    })
    .encode(&mut bytes)
    .unwrap();
    STANDARD.encode(bytes)
}

fn reply(broker: &mut Broker) -> HostCommand {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(command) = broker.poll().unwrap() {
            return command;
        }
        assert!(Instant::now() < deadline, "signing reply timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn multiplexed_signatures_remain_bound_to_their_channels() {
    let store = Arc::new(Memory::default());
    let mut broker = Broker::new(store.clone(), "one").unwrap();
    assert!(broker.open(0).is_err());
    assert!(broker.open(2).is_err());
    for id in 1..=MAX_CHANNELS as u64 {
        broker.open(id).unwrap();
        broker.request(id, &request()).unwrap();
        assert!(broker.request(id, &request()).is_err());
    }
    assert!(broker.open(MAX_CHANNELS as u64 + 1).is_err());
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..MAX_CHANNELS {
        let HostCommand::SigningReply { channel, data } = reply(&mut broker) else {
            panic!("expected a signature");
        };
        assert!(seen.insert(channel));
        let bytes = decode(&data).unwrap();
        let Response::SignResponse(signature) = Response::decode(&mut bytes.as_slice()).unwrap()
        else {
            panic!("expected SSH signature response");
        };
        KeyData::Ed25519(Ed25519Keypair::from_seed(&[1; 32]).public)
            .verify(b"boot-bound signature", &signature)
            .unwrap();
    }
    assert_eq!(store.0.load(Ordering::SeqCst), MAX_CHANNELS);
    broker.close(1).unwrap();
    broker.close(1).unwrap();
    assert!(broker.open(1).is_err());
    assert!(broker.request(1, &request()).is_err());
    broker.open(MAX_CHANNELS as u64 + 1).unwrap();
    broker.revoke().unwrap();
    assert!(broker.channels.is_empty());
    assert!(broker.poll().unwrap().is_none());
}

#[test]
fn malformed_or_expired_channels_close_independently() {
    let mut broker = Broker::new(Arc::new(Memory::default()), "one").unwrap();
    broker.open(1).unwrap();
    broker.open(2).unwrap();
    broker.request(1, &STANDARD.encode([255])).unwrap();
    assert!(matches!(
        reply(&mut broker),
        HostCommand::SigningClose { channel: 1 }
    ));
    broker.request(2, &STANDARD.encode([11])).unwrap();
    assert!(matches!(
        reply(&mut broker),
        HostCommand::SigningReply { channel: 2, .. }
    ));
    broker.request(2, &request()).unwrap();
    broker.channels[&2].pending = Some(Instant::now() - Duration::from_secs(31));
    assert!(matches!(
        reply(&mut broker),
        HostCommand::SigningClose { channel: 2 }
    ));
    assert!(broker.close(3).is_err());
}

#[test]
fn session_revocation_discards_queued_replies_and_grants() {
    use crate::apple::session::{
        GuestEvent, Session,
        tests::{event, job},
    };
    let store = Arc::new(Memory::default());
    let mut session = Session::new("current".into(), None);
    let prepare = || {
        let mut prepared = job()?;
        prepared.job.signing = true;
        prepared.signing = Some(store.clone());
        Ok(prepared)
    };
    assert!(
        session
            .accept(event(0, GuestEvent::SigningOpen { channel: 1 }), prepare)
            .is_err()
    );
    assert!(session.signing.is_none());
    session
        .accept(event(0, GuestEvent::Hello {}), prepare)
        .unwrap();
    assert!(session.signing.is_none());
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), prepare)
        .unwrap();
    assert!(!String::from_utf8_lossy(&session.outgoing).contains("host-only-signing-authority"));
    session
        .accept(event(2, GuestEvent::SigningOpen { channel: 1 }), prepare)
        .unwrap();
    session
        .accept(
            event(
                3,
                GuestEvent::SigningRequest {
                    channel: 1,
                    data: request(),
                },
            ),
            prepare,
        )
        .unwrap();
    let broker = session.signing.as_mut().unwrap();
    let response = reply(broker);
    session.queue(response).unwrap();
    session
        .accept(event(4, GuestEvent::AgentReady {}), prepare)
        .unwrap();
    assert!(session.drain().unwrap());
    session
        .accept(
            event(
                5,
                GuestEvent::SigningRequest {
                    channel: 1,
                    data: request(),
                },
            ),
            prepare,
        )
        .unwrap();
    let response = reply(session.signing.as_mut().unwrap());
    session.queue(response).unwrap();
    session
        .accept(event(6, GuestEvent::Completed { success: true }), prepare)
        .unwrap();
    assert!(session.outgoing.is_empty());
    assert!(session.signing.as_ref().unwrap().channels.is_empty());
    assert!(
        session
            .accept(event(7, GuestEvent::SigningOpen { channel: 2 }), prepare)
            .is_err()
    );
    let mut replacement = Broker::new(store.clone(), "replacement").unwrap();
    replacement.open(1).unwrap();
    replacement.request(1, &request()).unwrap();
    assert!(matches!(
        reply(&mut replacement),
        HostCommand::SigningReply { channel: 1, .. }
    ));
    assert_eq!(store.0.load(Ordering::SeqCst), 3);
}

#[test]
fn protocol_failure_revokes_every_established_channel() {
    use crate::apple::{
        link::Link,
        session::{Session, settings::Settings, tests::config},
    };
    let (config, image) = config();
    let settings = Settings::new(&config, &config.slots[0], &image, None).unwrap();
    let (mut link, _worker) = Link::new(config.network.subnet.slot(0).unwrap()).unwrap();
    let mut session = Session::new("current".into(), None);
    let mut broker = Broker::new(Arc::new(Memory::default()), "current").unwrap();
    broker.open(1).unwrap();
    broker.open(2).unwrap();
    broker.request(1, &request()).unwrap();
    session.signing = Some(broker);
    session.incoming = b"malformed frame\n".to_vec();
    assert!(session.poll(&mut link, &settings).is_err());
    assert!(session.revoked);
    assert!(session.signing.as_ref().unwrap().channels.is_empty());
    assert!(session.outgoing.is_empty());
    assert!(session.poll(&mut link, &settings).is_err());
    session.revoke().unwrap();
    assert!(!session.drain().unwrap());
}

#[test]
// [spec:ars:req:crabapple.isolation.signing/test]
fn stale_boot_requests_cannot_use_a_sibling_grant() {
    use crate::apple::{
        link::Link,
        session::{
            GuestEvent, Session,
            settings::Settings,
            tests::{config, event, job},
        },
    };
    let (config, image) = config();
    let settings = Settings::new(&config, &config.slots[0], &image, None).unwrap();
    let stores = [Arc::new(Memory::default()), Arc::new(Memory::default())];
    let mut sessions = vec![];
    for (name, store) in ["previous", "current"].into_iter().zip(&stores) {
        let mut session = Session::new(name.into(), None);
        for (sequence, kind) in [
            GuestEvent::Hello {},
            GuestEvent::BootstrapReady {},
            GuestEvent::SigningOpen { channel: 1 },
        ]
        .into_iter()
        .enumerate()
        {
            let mut message = event(sequence as u64, kind);
            message.boot_id = (sequence != 0).then(|| name.into());
            session
                .accept(message, || {
                    let mut prepared = job()?;
                    prepared.job.signing = true;
                    prepared.signing = Some(store.clone());
                    Ok(prepared)
                })
                .unwrap();
        }
        sessions.push(session);
    }
    let mut stale = event(
        3,
        GuestEvent::SigningRequest {
            channel: 1,
            data: request(),
        },
    );
    stale.boot_id = Some("previous".into());
    sessions[1].incoming = serde_json::to_vec(&stale).unwrap();
    sessions[1].incoming.push(b'\n');
    let (mut link, _worker) = Link::new(config.network.subnet.slot(1).unwrap()).unwrap();
    assert!(sessions[1].poll(&mut link, &settings).is_err());
    assert!(sessions[1].signing.as_ref().unwrap().channels.is_empty());
    assert_eq!(stores[1].0.load(Ordering::SeqCst), 0);
    sessions[0].accept(stale, job).unwrap();
    assert!(matches!(
        reply(sessions[0].signing.as_mut().unwrap()),
        HostCommand::SigningReply { channel: 1, .. }
    ));
    assert_eq!(stores[0].0.load(Ordering::SeqCst), 1);
    sessions[0].revoke().unwrap();
}
