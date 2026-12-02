use std::{
    fs,
    io::{BufRead, BufReader},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
};

use anyhow::ensure;
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use serde_json::json;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

use super::*;

pub(crate) struct Registry {
    pub client: Client,
    pub image: String,
    pub pinned: String,
    pub corrupt_layer: Arc<AtomicBool>,
    pub downloads: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<()>>>,
}

enum Body {
    Bytes(Vec<u8>),
    File(PathBuf),
}

impl Registry {
    pub fn new(layer: &Path) -> Self {
        let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let roots =
            RootCerts::new_with_certs(&[Certificate::from_der(certificate.cert.der()).to_owned()]);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let registry = listener.local_addr().unwrap().to_string();
        let credential = Credential {
            username: "fixture".into(),
            password: sha256_hex(&certificate.signing_key.serialize_der()),
        };
        let authorization = credential.basic_header();
        let mut credentials = Credentials::default();
        credentials.set(&registry, credential);
        let mut client = Client::new(credentials, Platform::MacosArm64);
        client.agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_per_read(Some(Duration::from_secs(120)))
            .proxy(None)
            .tls_config(TlsConfig::builder().root_certs(roots).build())
            .build()
            .new_agent();
        let config = serde_json::to_vec(&json!({
            "architecture": "arm64", "os": "darwin",
            "config": {"Env": ["IMAGE_SOURCE=registry-fixture"]}
        }))
        .unwrap();
        let config_digest = format!("sha256:{}", sha256_hex(&config));
        let mut file = File::open(layer).unwrap();
        let size = file.metadata().unwrap().len();
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 1024 * 1024];
        loop {
            let count = file.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        let layer_digest = format!("sha256:{}", hex(&hasher.finalize()));
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": config_digest, "size": config.len(), "mediaType": "application/vnd.oci.image.config.v1+json"},
            "layers": [{"digest": layer_digest, "size": size, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]
        })).unwrap();
        let digest = format!("sha256:{}", sha256_hex(&manifest));
        let index = serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [
            {"digest": format!("sha256:{:064x}", 0), "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": digest, "size": manifest.len(), "platform": {"os": "darwin", "architecture": "arm64"}}
        ]})).unwrap();
        let layer_path = format!("/v2/macos/blobs/{layer_digest}");
        let resources = HashMap::from([
            ("/v2/macos/manifests/latest".into(), Body::Bytes(index)),
            (
                format!("/v2/macos/manifests/{digest}"),
                Body::Bytes(manifest),
            ),
            (
                format!("/v2/macos/blobs/{config_digest}"),
                Body::Bytes(config),
            ),
            (layer_path.clone(), Body::File(layer.into())),
        ]);
        let stop = Arc::new(AtomicBool::new(false));
        let corrupt_layer = Arc::new(AtomicBool::new(true));
        let downloads = Arc::new(AtomicUsize::new(0));
        let done = stop.clone();
        let corrupt = corrupt_layer.clone();
        let count = downloads.clone();
        let tls = Arc::new(tls);
        let thread = thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                stream.set_write_timeout(Some(Duration::from_secs(30)))?;
                let mut stream = StreamOwned::new(ServerConnection::new(tls.clone())?, stream);
                let (path, authorized) = request(&mut stream, &authorization)?;
                if !authorized {
                    stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                } else if path == layer_path && corrupt.load(Ordering::Acquire) {
                    count.fetch_add(1, Ordering::Relaxed);
                    respond(&mut stream, Some(&Body::Bytes(b"corrupt layer".to_vec())))?;
                } else {
                    if path == layer_path {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    respond(&mut stream, resources.get(&path))?;
                }
                stream.conn.send_close_notify();
                stream.flush()?;
            }
            Ok(())
        });
        Self {
            client,
            image: format!("{registry}/macos:latest"),
            pinned: format!("{registry}/macos@{digest}"),
            corrupt_layer,
            downloads,
            stop,
            thread: Some(thread),
        }
    }
}

fn request(
    stream: &mut StreamOwned<ServerConnection, TcpStream>,
    authorization: &str,
) -> Result<(String, bool)> {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    let path = request
        .split_whitespace()
        .nth(1)
        .context("missing HTTP path")?
        .to_owned();
    let mut authorized = false;
    let mut total = request.len();
    loop {
        let mut line = String::new();
        ensure!(reader.read_line(&mut line)? > 0, "truncated HTTP headers");
        total += line.len();
        ensure!(total <= 64 * 1024, "oversized HTTP headers");
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            authorized = value.trim() == authorization;
        }
    }
    Ok((path, authorized))
}

fn respond(stream: &mut impl Write, body: Option<&Body>) -> Result<()> {
    let Some(body) = body else {
        stream.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        return Ok(());
    };
    let (size, mut reader): (u64, Box<dyn Read>) = match body {
        Body::Bytes(bytes) => (bytes.len() as u64, Box::new(bytes.as_slice())),
        Body::File(path) => {
            let file = File::open(path)?;
            (file.metadata()?.len(), Box::new(file))
        }
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
    )?;
    std::io::copy(&mut reader, stream)?;
    Ok(())
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let result = self.thread.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap().unwrap();
        } else if !matches!(&result, Ok(Ok(()))) {
            eprintln!("registry fixture also failed: {result:?}");
        }
    }
}

// [spec:ars:req:images.registry.challenge/test/integration]
// [spec:ars:req:images.registry.integrity/test/integration]
#[test]
fn tls_downloads_require_authentication_and_valid_content() {
    let path = std::env::temp_dir().join(format!("arsonist-tls-registry-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let layer = path.join("layer");
    fs::write(&layer, b"complete fixture layer").unwrap();
    let mut registry = Registry::new(&layer);
    let reference = Reference::parse(&registry.image).unwrap();
    let resolved = registry.client.resolve(&reference).unwrap();
    assert_eq!(reference.pinned(&resolved.digest), registry.pinned);
    let config = registry
        .client
        .image_config(&reference, &resolved.manifest)
        .unwrap();
    assert_eq!(config.os, "darwin");
    assert_eq!(config.architecture, "arm64");
    let blob = &resolved.manifest.layers[0];
    let downloaded = path.join("downloaded");
    assert!(
        registry
            .client
            .blob_to_file(&reference, blob, &downloaded)
            .is_err()
    );
    registry.corrupt_layer.store(false, Ordering::Release);
    registry
        .client
        .blob_to_file(&reference, blob, &downloaded)
        .unwrap();
    assert_eq!(fs::read(&downloaded).unwrap(), fs::read(&layer).unwrap());
    assert_eq!(registry.downloads.load(Ordering::Acquire), 2);
    drop(registry);
    fs::remove_dir_all(path).unwrap();
}
