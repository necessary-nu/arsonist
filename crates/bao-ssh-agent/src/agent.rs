//! The agent: an Ed25519-only SSH agent wire server (draft-miller-ssh-agent /
//! RFC 8709) offering one key and having its key store sign with it.

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::{JoinHandle, spawn_blocking};

use crate::openbao::Transit;

/// Maximum SSH agent message payload length (256 KiB, matching OpenSSH
/// `AGENT_MAX_LEN`). Larger frames are rejected before allocation.
pub const MAX_MESSAGE_LEN: usize = 256 * 1024;

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const ED25519_KEY_TYPE: &[u8] = b"ssh-ed25519";

/// Where the key is, which signs for the agent: OpenBao's transit engine,
/// or in tests, memory. Called from a blocking thread.
// [spec:ars:req:security.agent]
pub trait KeyStore: Send + Sync + 'static {
    /// The key's latest version, and that version's Ed25519 public key.
    fn latest(&self) -> Result<(u64, [u8; 32])>;
    /// Version `version`'s Ed25519 signature over `data`.
    fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]>;
    /// The key's name, for `ssh-add -l` and the log.
    fn name(&self) -> String;
}

impl KeyStore for Transit {
    fn latest(&self) -> Result<(u64, [u8; 32])> {
        Transit::latest(self)
    }

    fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]> {
        Transit::sign(self, version, data)
    }

    fn name(&self) -> String {
        Transit::name(self)
    }
}

fn write_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("SSH wire string fits in u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn read_ssh_string<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len_bytes, rest) = cursor.split_at_checked(4)?;
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let (data, tail) = rest.split_at_checked(len)?;
    *cursor = tail;
    Some(data)
}

fn encode_ed25519_key_blob(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + ED25519_KEY_TYPE.len() + 4 + 32);
    write_ssh_string(&mut blob, ED25519_KEY_TYPE);
    write_ssh_string(&mut blob, pubkey);
    blob
}

fn encode_ed25519_sig_blob(sig: &[u8; 64]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + ED25519_KEY_TYPE.len() + 4 + 64);
    write_ssh_string(&mut blob, ED25519_KEY_TYPE);
    write_ssh_string(&mut blob, sig);
    blob
}

/// The key as an `authorized_keys` line, to register with a git host.
// [spec:ars:def:security.agent.identity]
pub fn public_key(store: &dyn KeyStore) -> Result<String> {
    let (version, public_key) = store.latest()?;
    let blob = encode_ed25519_key_blob(&public_key);
    let comment = format!("{} v{version}", store.name());
    Ok(format!("ssh-ed25519 {} {comment}", STANDARD.encode(blob)))
}

/// A version of the key, and its Ed25519 public key.
type Version = (u64, [u8; 32]);

/// The agent, cloned for each connection. The clones share the key's
/// version, looked up once: a rotation while the agent runs cannot have ssh
/// offer one version and sign with another.
#[derive(Clone)]
pub struct Agent {
    store: Arc<dyn KeyStore>,
    latest: Arc<Mutex<Option<Version>>>,
    /// Whom the agent serves, to log its signatures under.
    label: Arc<str>,
}

impl Agent {
    pub fn new(store: Arc<dyn KeyStore>, label: &str) -> Agent {
        Agent {
            store,
            latest: Arc::default(),
            label: label.into(),
        }
    }

    // [spec:ars:req:security.agent.versioned-signing]
    async fn latest(&self) -> Result<(u64, Vec<u8>)> {
        let cached = *self.latest.lock().unwrap_or_else(|e| e.into_inner());
        let (version, public_key) = match cached {
            Some(latest) => latest,
            None => {
                let store = self.store.clone();
                let found = spawn_blocking(move || store.latest())
                    .await
                    .context("key lookup task panicked")??;
                *self.latest.lock().unwrap_or_else(|e| e.into_inner()) = Some(found);
                found
            }
        };
        Ok((version, encode_ed25519_key_blob(&public_key)))
    }

    // [spec:ars:def:security.agent.identity]
    // [spec:ars:req:security.agent]
    // [spec:ars:req:security.agent.versioned-signing]
    // [spec:ars:req:security.agent.refusals]
    async fn handle_message(&self, msg: &[u8]) -> Vec<u8> {
        let Some((&msg_type, mut body)) = msg.split_first() else {
            return vec![SSH_AGENT_FAILURE];
        };
        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if !body.is_empty() {
                    return vec![SSH_AGENT_FAILURE];
                }
                match self.latest().await {
                    Ok((version, key_blob)) => {
                        let comment = format!("{} v{version}", self.store.name());
                        let mut out =
                            Vec::with_capacity(1 + 4 + 4 + key_blob.len() + 4 + comment.len());
                        out.push(SSH_AGENT_IDENTITIES_ANSWER);
                        out.extend_from_slice(&1u32.to_be_bytes());
                        write_ssh_string(&mut out, &key_blob);
                        write_ssh_string(&mut out, comment.as_bytes());
                        out
                    }
                    Err(e) => {
                        log::error!("{}: {e:#}", self.label);
                        vec![SSH_AGENT_FAILURE]
                    }
                }
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let Some(key_blob) = read_ssh_string(&mut body) else {
                    return vec![SSH_AGENT_FAILURE];
                };
                let Some(data) = read_ssh_string(&mut body) else {
                    return vec![SSH_AGENT_FAILURE];
                };
                // Flags (u32) must be present with no trailing bytes.
                if body.len() != 4 {
                    return vec![SSH_AGENT_FAILURE];
                }
                let (version, expected_blob) = match self.latest().await {
                    Ok(v) => v,
                    Err(e) => {
                        log::error!("{}: {e:#}", self.label);
                        return vec![SSH_AGENT_FAILURE];
                    }
                };
                if key_blob != expected_blob.as_slice() {
                    log::error!("{}: asked to sign with a key it does not have", self.label);
                    return vec![SSH_AGENT_FAILURE];
                }
                let store = self.store.clone();
                let payload = data.to_vec();
                let sig = match spawn_blocking(move || store.sign(version, &payload)).await {
                    Ok(Ok(sig)) => sig,
                    Ok(Err(e)) => {
                        log::error!("{}: {e:#}", self.label);
                        return vec![SSH_AGENT_FAILURE];
                    }
                    Err(e) => {
                        log::error!("{}: signing task failed: {e}", self.label);
                        return vec![SSH_AGENT_FAILURE];
                    }
                };
                log::info!(
                    "{}: signed with {} v{version}",
                    self.label,
                    self.store.name()
                );
                let sig_blob = encode_ed25519_sig_blob(&sig);
                let mut out = Vec::with_capacity(1 + 4 + sig_blob.len());
                out.push(SSH_AGENT_SIGN_RESPONSE);
                write_ssh_string(&mut out, &sig_blob);
                out
            }
            _ => vec![SSH_AGENT_FAILURE],
        }
    }
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MESSAGE_LEN {
        bail!("invalid ssh-agent frame length {len} (max {MAX_MESSAGE_LEN})");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    let len = u32::try_from(payload.len()).context("ssh-agent response exceeds u32::MAX")?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, agent: Agent) {
    loop {
        match read_frame(&mut stream).await {
            Ok(Some(msg)) => {
                let response = agent.handle_message(&msg).await;
                if let Err(e) = write_frame(&mut stream, &response).await {
                    log::debug!("{}: write failed: {e}", agent.label);
                    return;
                }
            }
            Ok(None) => return,
            Err(e) => {
                log::debug!("{}: framing error: {e:#}", agent.label);
                return;
            }
        }
    }
}

#[cfg(unix)]
async fn accept_unix(listener: tokio::net::UnixListener, agent: Agent) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let agent = agent.clone();
        tokio::spawn(async move {
            handle_connection(stream, agent).await;
        });
    }
}

/// Serve on a unix socket only its owner may use, until dropped.
#[cfg(unix)]
pub async fn serve_unix(path: &std::path::Path, agent: Agent) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    accept_unix(listener, agent).await
}

/// Serve on a named pipe, such as `\\.\pipe\openssh-ssh-agent`, Windows
/// OpenSSH's own, until dropped.
#[cfg(windows)]
pub async fn serve_pipe(name: &str, agent: Agent) -> Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(name)?;
    loop {
        server.connect().await?;
        let connected = server;
        server = ServerOptions::new().create(name)?;
        let agent = agent.clone();
        tokio::spawn(async move {
            handle_connection(connected, agent).await;
        });
    }
}

/// Agents served from a runtime of their own, for callers that have none.
pub struct Background {
    runtime: tokio::runtime::Runtime,
}

/// One agent being served; dropping it stops the listening. Connections
/// already made are answered until their clients hang up.
pub struct Serving(JoinHandle<()>);

// [spec:ars:sem:security.agent.listener-lifetime]
impl Drop for Serving {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Background {
    pub fn new() -> Result<Background> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("bao-ssh-agent")
            .enable_all()
            .build()?;
        Ok(Background { runtime })
    }

    /// Serve `agent` on `listener`, which the caller has bound and given
    /// the permissions it wants.
    #[cfg(unix)]
    pub fn serve(
        &self,
        listener: std::os::unix::net::UnixListener,
        agent: Agent,
    ) -> Result<Serving> {
        listener.set_nonblocking(true)?;
        let listener = {
            let _runtime = self.runtime.enter();
            tokio::net::UnixListener::from_std(listener)?
        };
        let label = agent.label.clone();
        Ok(Serving(self.runtime.spawn(async move {
            if let Err(e) = accept_unix(listener, agent).await {
                log::error!("{label}: the agent stopped: {e}");
            }
        })))
    }

    /// Serve `agent` on a Windows named pipe until the returned handle drops.
    #[cfg(windows)]
    pub fn serve_pipe(&self, name: String, agent: Agent) -> Result<Serving> {
        let label = agent.label.clone();
        Ok(Serving(self.runtime.spawn(async move {
            if let Err(e) = serve_pipe(&name, agent).await {
                log::error!("{label}: the agent stopped: {e}");
            }
        })))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::io::{Read as _, Write as _};
    #[cfg(unix)]
    use std::os::unix::net::{UnixListener, UnixStream};
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(unix)]
    use std::time::{Duration, Instant};

    #[cfg(unix)]
    use anyhow::bail;
    #[cfg(unix)]
    use ed25519_dalek::Verifier as _;
    use ed25519_dalek::{Signature as DalekSig, Signer as _, SigningKey};

    use super::*;

    /// Transit's part, played by keys in memory: version n is seeded with n.
    struct Memory {
        latest: AtomicU64,
    }

    impl Memory {
        fn at(version: u64) -> Arc<Memory> {
            Arc::new(Memory {
                latest: AtomicU64::new(version),
            })
        }

        fn signing_key(version: u64) -> SigningKey {
            SigningKey::from_bytes(&[version as u8; 32])
        }

        #[cfg(unix)]
        fn key_blob(version: u64) -> Vec<u8> {
            encode_ed25519_key_blob(&Self::signing_key(version).verifying_key().to_bytes())
        }
    }

    impl KeyStore for Memory {
        fn latest(&self) -> Result<(u64, [u8; 32])> {
            let version = self.latest.load(Ordering::SeqCst);
            Ok((
                version,
                Self::signing_key(version).verifying_key().to_bytes(),
            ))
        }

        fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]> {
            let sig: DalekSig = Self::signing_key(version).sign(data);
            Ok(sig.to_bytes())
        }

        fn name(&self) -> String {
            "transit/test".into()
        }
    }

    /// OpenBao out of reach.
    #[cfg(unix)]
    struct Unreachable;

    #[cfg(unix)]
    impl KeyStore for Unreachable {
        fn latest(&self) -> Result<(u64, [u8; 32])> {
            bail!("could not reach OpenBao")
        }

        fn sign(&self, _: u64, _: &[u8]) -> Result<[u8; 64]> {
            bail!("could not reach OpenBao")
        }

        fn name(&self) -> String {
            "transit/test".into()
        }
    }

    #[cfg(unix)]
    struct TestClient(UnixStream);

    #[cfg(unix)]
    impl TestClient {
        fn round_trip(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
            let len = u32::try_from(payload.len())?;
            self.0.write_all(&len.to_be_bytes())?;
            self.0.write_all(payload)?;
            self.0.flush()?;
            let mut len_buf = [0u8; 4];
            self.0.read_exact(&mut len_buf)?;
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            let mut resp = vec![0u8; resp_len];
            self.0.read_exact(&mut resp)?;
            Ok(resp)
        }

        fn request_identities(&mut self) -> Result<Vec<(Vec<u8>, String)>> {
            let resp = self.round_trip(&[SSH_AGENTC_REQUEST_IDENTITIES])?;
            if resp == [SSH_AGENT_FAILURE] {
                bail!("SSH_AGENT_FAILURE");
            }
            assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
            let mut cursor = &resp[1..];
            let (n_bytes, rest) = cursor.split_at(4);
            let count = u32::from_be_bytes([n_bytes[0], n_bytes[1], n_bytes[2], n_bytes[3]]);
            cursor = rest;
            let mut out = Vec::new();
            for _ in 0..count {
                let blob = read_ssh_string(&mut cursor).unwrap().to_vec();
                let comment =
                    std::str::from_utf8(read_ssh_string(&mut cursor).unwrap())?.to_owned();
                out.push((blob, comment));
            }
            assert!(cursor.is_empty());
            Ok(out)
        }

        fn sign(&mut self, key_blob: &[u8], data: &[u8]) -> Result<[u8; 64]> {
            let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
            write_ssh_string(&mut req, key_blob);
            write_ssh_string(&mut req, data);
            req.extend_from_slice(&0u32.to_be_bytes());
            let resp = self.round_trip(&req)?;
            if resp == [SSH_AGENT_FAILURE] {
                bail!("SSH_AGENT_FAILURE");
            }
            assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
            let mut cursor = &resp[1..];
            let mut sig_blob = read_ssh_string(&mut cursor).unwrap();
            assert!(cursor.is_empty());
            let alg = read_ssh_string(&mut sig_blob).unwrap();
            assert_eq!(alg, ED25519_KEY_TYPE);
            let raw = read_ssh_string(&mut sig_blob).unwrap();
            assert!(sig_blob.is_empty());
            Ok(raw.try_into()?)
        }
    }

    #[cfg(unix)]
    struct Served {
        _background: Background,
        serving: Option<Serving>,
        path: PathBuf,
    }

    #[cfg(unix)]
    impl Served {
        fn client(&self) -> TestClient {
            TestClient(UnixStream::connect(&self.path).unwrap())
        }
    }

    #[cfg(unix)]
    impl Drop for Served {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[cfg(unix)]
    fn serve(store: Arc<dyn KeyStore>) -> Served {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "bao-ssh-agent-{}-{}.sock",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&path);
        let background = Background::new().unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let serving = background
            .serve(listener, Agent::new(store, "test"))
            .unwrap();
        Served {
            _background: background,
            serving: Some(serving),
            path,
        }
    }

    // [spec:ars:req:security.agent/test]
    // [spec:ars:def:security.agent.identity/test]
    #[cfg(unix)]
    #[test]
    fn it_offers_the_one_key_and_signs_with_it() {
        let served = serve(Memory::at(1));
        let mut client = served.client();

        let identities = client.request_identities().unwrap();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].0, Memory::key_blob(1));
        assert_eq!(identities[0].1, "transit/test v1");

        let data = b"a session's exchange hash, as ssh would send it";
        let sig_bytes = client.sign(&Memory::key_blob(1), data).unwrap();
        let sig = DalekSig::from_bytes(&sig_bytes);
        Memory::signing_key(1)
            .verifying_key()
            .verify(data, &sig)
            .unwrap();
    }

    // [spec:ars:req:security.agent.versioned-signing/test]
    #[cfg(unix)]
    #[test]
    fn a_rotation_while_it_runs_changes_nothing_it_offers() {
        let store = Memory::at(1);
        let served = serve(store.clone());
        assert_eq!(
            served.client().request_identities().unwrap()[0].1,
            "transit/test v1"
        );
        store.latest.store(2, Ordering::SeqCst);

        let mut client = served.client();
        assert_eq!(client.request_identities().unwrap()[0].1, "transit/test v1");
        let sig_bytes = client.sign(&Memory::key_blob(1), b"data").unwrap();
        let sig = DalekSig::from_bytes(&sig_bytes);
        Memory::signing_key(1)
            .verifying_key()
            .verify(b"data", &sig)
            .unwrap();
        assert!(client.sign(&Memory::key_blob(2), b"data").is_err());
    }

    // [spec:ars:req:security.agent.versioned-signing/test]
    #[cfg(unix)]
    #[test]
    fn it_signs_with_no_other_key() {
        let served = serve(Memory::at(1));
        let mut client = served.client();
        assert!(client.sign(&Memory::key_blob(7), b"data").is_err());
    }

    // [spec:ars:req:security.agent.refusals/test]
    #[cfg(unix)]
    #[test]
    fn it_refuses_what_it_does_not_do_and_keeps_answering() {
        let served = serve(Memory::at(1));
        let mut client = served.client();
        assert_eq!(client.round_trip(&[19]).unwrap(), vec![SSH_AGENT_FAILURE]);
        let mut lock = vec![22];
        write_ssh_string(&mut lock, b"a passphrase");
        assert_eq!(client.round_trip(&lock).unwrap(), vec![SSH_AGENT_FAILURE]);
        assert_eq!(client.request_identities().unwrap().len(), 1);
    }

    // [spec:ars:req:security.agent.refusals/test]
    #[cfg(unix)]
    #[test]
    fn oversized_and_zero_length_frames_are_rejected() {
        let served = serve(Memory::at(1));

        let mut oversized = UnixStream::connect(&served.path).unwrap();
        let bad_len = (MAX_MESSAGE_LEN as u32) + 1;
        oversized.write_all(&bad_len.to_be_bytes()).unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(oversized.read(&mut buf).unwrap(), 0);

        let mut zero = UnixStream::connect(&served.path).unwrap();
        zero.write_all(&0u32.to_be_bytes()).unwrap();
        assert_eq!(zero.read(&mut buf).unwrap(), 0);

        assert_eq!(served.client().request_identities().unwrap().len(), 1);
    }

    // [spec:ars:req:security.agent.refusals/test]
    #[cfg(unix)]
    #[test]
    fn openbao_out_of_reach_is_a_refusal_not_a_hang() {
        let served = serve(Arc::new(Unreachable));
        let mut client = served.client();
        assert!(client.request_identities().is_err());
        assert!(client.sign(&Memory::key_blob(1), b"data").is_err());
    }

    // [spec:ars:sem:security.agent.listener-lifetime/test]
    #[cfg(unix)]
    #[test]
    fn it_stops_listening_when_dropped() {
        let mut served = serve(Memory::at(1));
        let mut kept = served.client();
        assert_eq!(kept.request_identities().unwrap().len(), 1);

        drop(served.serving.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        while UnixStream::connect(&served.path).is_ok() {
            assert!(Instant::now() < deadline, "still listening");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            kept.request_identities().unwrap().len(),
            1,
            "a connection made before goes on being answered"
        );
    }

    // [spec:ars:def:security.agent.identity/test]
    #[test]
    fn the_public_key_is_an_authorized_keys_line() {
        let line = public_key(&*Memory::at(3)).unwrap();
        assert!(line.starts_with("ssh-ed25519 AAAA"), "{line}");
        assert!(line.ends_with(" transit/test v3"), "{line}");
    }

    #[test]
    fn background_runtime_starts_on_all_platforms() {
        let _bg = Background::new().unwrap();
    }
}
