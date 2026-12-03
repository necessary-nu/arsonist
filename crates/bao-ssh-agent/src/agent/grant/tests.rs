use std::{
    io::{Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use signature::{Signer, Verifier};
use ssh_agent_lib::{
    blocking::Client,
    proto::{PublicCredential, SignRequest},
    ssh_key::{Signature, private::Ed25519Keypair, public::KeyData},
};

use super::*;
use crate::KeyStore;

#[derive(Default)]
struct Memory {
    version: AtomicU64,
    signatures: AtomicUsize,
    blocked: Option<(mpsc::SyncSender<()>, Mutex<mpsc::Receiver<()>>)>,
}

fn key(version: u64) -> KeyData {
    KeyData::Ed25519(Ed25519Keypair::from_seed(&[version as u8; 32]).public)
}

impl KeyStore for Memory {
    fn latest(&self) -> Result<(u64, [u8; 32])> {
        let version = self.version.load(Ordering::SeqCst);
        Ok((
            version,
            Ed25519Keypair::from_seed(&[version as u8; 32]).public.0,
        ))
    }

    fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]> {
        self.signatures.fetch_add(1, Ordering::SeqCst);
        if let Some((started, release)) = &self.blocked {
            started.send(())?;
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))?;
        }
        let signature: Signature =
            Ed25519Keypair::from_seed(&[version as u8; 32]).try_sign(data)?;
        Ok(signature.as_bytes().try_into()?)
    }

    fn name(&self) -> String {
        "transit/channel-test".into()
    }
}

fn channel(background: &Background, agent: Agent) -> (Grant, UnixStream) {
    let (server, client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    (background.serve_channel(server, agent).unwrap(), client)
}

fn request(version: u64) -> SignRequest {
    SignRequest {
        credential: PublicCredential::Key(key(version)),
        data: b"session hash".to_vec(),
        flags: 0,
    }
}

fn finished(grant: &Grant) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !grant.is_finished() {
        assert!(
            Instant::now() < deadline,
            "signing dispatcher remained alive"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn revocation_closes_channels_and_spares_replacements() {
    let background = Background::new().unwrap();
    let store = Arc::new(Memory::default());
    let first = Agent::new(store.clone(), "boot-one");
    let (grant, stream) = channel(&background, first.clone());
    let (sibling, stream_two) = channel(&background, first);
    let mut client = Client::new(stream);
    let mut other = Client::new(stream_two);
    assert_eq!(client.request_identities().unwrap().len(), 1);
    assert_eq!(other.request_identities().unwrap().len(), 1);
    let signature = client.sign(request(0)).unwrap();
    key(0).verify(b"session hash", &signature).unwrap();
    grant.revoke().unwrap();
    grant.revoke().unwrap();
    finished(&grant);
    assert!(client.sign(request(0)).is_err());
    assert!(client.request_identities().is_err());
    assert_eq!(other.request_identities().unwrap().len(), 1);
    drop(sibling);
    assert!(other.sign(request(0)).is_err());
    store.version.store(1, Ordering::SeqCst);
    let (replacement_grant, stream) = channel(&background, Agent::new(store.clone(), "boot-two"));
    let mut replacement = Client::new(stream);
    assert_eq!(
        replacement.request_identities().unwrap()[0]
            .credential
            .key_data(),
        &key(1)
    );
    let signature = replacement.sign(request(1)).unwrap();
    key(1).verify(b"session hash", &signature).unwrap();
    assert!(client.sign(request(1)).is_err());
    assert_eq!(store.signatures.load(Ordering::SeqCst), 2);
    drop(background);
    assert!(replacement.request_identities().is_err());
    assert!(replacement_grant.is_finished());
}

#[test]
fn revocation_discards_an_inflight_signature() {
    let background = Background::new().unwrap();
    let (entered, started) = mpsc::sync_channel(1);
    let (release, blocked) = mpsc::channel();
    let store = Arc::new(Memory {
        blocked: Some((entered, Mutex::new(blocked))),
        ..Memory::default()
    });
    let (grant, stream) = channel(&background, Agent::new(store.clone(), "boot-one"));
    let client = std::thread::spawn(move || Client::new(stream).sign(request(0)));
    started.recv_timeout(Duration::from_secs(2)).unwrap();
    grant.revoke().unwrap();
    finished(&grant);
    assert!(client.join().unwrap().is_err());
    release.send(()).unwrap();
    assert_eq!(store.signatures.load(Ordering::SeqCst), 1);
}

#[test]
fn framing_bounds_partial_and_coalesced_messages() {
    let background = Background::new().unwrap();
    let store = Arc::new(Memory::default());
    let (grant, mut stream) = channel(&background, Agent::new(store.clone(), "boot-one"));
    let identities = [0, 0, 0, 1, 11];
    for byte in identities {
        stream.write_all(&[byte]).unwrap();
    }
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let mut body = vec![0; u32::from_be_bytes(header) as usize];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(body[0], 12);
    stream.write_all(&[0, 0, 0, 1, 19, 0, 0, 0, 1, 11]).unwrap();
    stream.read_exact(&mut header).unwrap();
    assert_eq!(u32::from_be_bytes(header), 1);
    let mut failure = [0];
    stream.read_exact(&mut failure).unwrap();
    assert_eq!(failure, [5]);
    stream.read_exact(&mut header).unwrap();
    let mut answer = vec![0; u32::from_be_bytes(header) as usize];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(answer, body);
    drop(stream);
    finished(&grant);

    for bytes in [
        vec![0, 0, 0, 0],
        u32::MAX.to_be_bytes().to_vec(),
        vec![0, 0, 0, 2, 11, 0],
        vec![0, 0, 0, 1, 255],
    ] {
        let (grant, mut stream) = channel(&background, Agent::new(store.clone(), "invalid"));
        stream.write_all(&bytes).unwrap();
        finished(&grant);
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    }
    assert_eq!(store.signatures.load(Ordering::SeqCst), 0);
}
