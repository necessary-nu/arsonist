//! OpenBao, and the Ed25519 key in its transit engine that the agent signs
//! with. The key never leaves OpenBao.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use ureq::config::Config;
use ureq::http::uri::Scheme;
use ureq::http::{Response, Uri};
use ureq::tls::{RootCerts, TlsConfig};
use ureq::{Body, Proxy};

/// How the agent knows itself to OpenBao.
#[derive(Debug, Clone, PartialEq)]
pub enum Login {
    /// `{"role_id": "…", "secret_id": "…"}` in `file`, read at every login,
    /// so a new secret id needs no restart. For machines.
    AppRole { mount: String, file: PathBuf },
    /// A token given directly, such as a person's from `bao login`. It is
    /// used until OpenBao refuses it.
    Token(String),
}

#[derive(Deserialize)]
struct AppRole {
    role_id: String,
    secret_id: String,
}

/// The hosts cleartext HTTP may go to, as a parsed URI's host field holds
/// them: an IPv6 literal keeps its brackets there.
const THIS_MACHINE: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];

// [spec:ars:syn:security.transit.address+1]
// [spec:ars:req:security.transit.origin]
/// Credentials go to this address, so only over TLS, or to this machine.
/// The address is read with the parser ureq connects by, so the scheme,
/// host and port checked are the ones the credentials travel to.
pub fn check_address(address: &str) -> Result<Uri> {
    let usage = "an https:// address, such as https://vault.example, \
                 or http:// to 127.0.0.1, localhost or [::1]";
    let uri: Uri = address
        .parse()
        .with_context(|| format!("{address:?}: {usage}"))?;
    let (Some(scheme), Some(authority)) = (uri.scheme(), uri.authority()) else {
        bail!("{address:?}: {usage}");
    };
    if authority.as_str().contains('@') {
        bail!("{address:?}: no user information in the address");
    }
    // The parser drops a fragment rather than refusing it, and `#` can only
    // start one.
    if uri.query().is_some() || address.contains('#') {
        bail!("{address:?}: no query or fragment in the address");
    }
    let host = authority.host();
    // A port that does not parse is dropped for the scheme's default.
    if authority.as_str().len() > host.len() && authority.port_u16().is_none() {
        bail!("{address:?}: a port number up to 65535");
    }
    let tls = *scheme == Scheme::HTTPS && !host.is_empty();
    let local = *scheme == Scheme::HTTP && THIS_MACHINE.contains(&host);
    if !(tls || local) {
        bail!("{address:?}: {usage}");
    }
    Ok(uri)
}

pub struct OpenBao {
    http: ureq::Agent,
    address: String,
    login: Login,
    /// The token in use, and when to log in again for a new one: at two
    /// thirds of its lease, or never for a token without one.
    token: Mutex<Option<(String, Option<Instant>)>>,
}

/// Each `errors` entry of an answer OpenBao refused, for the message.
fn errors(response: &mut Response<Body>) -> String {
    if response.status().is_redirection() {
        let to = response.headers().get("location");
        let to = to.and_then(|to| to.to_str().ok()).unwrap_or_default();
        return format!("a redirect to {to:?}, which is not followed");
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(16 * 1024)
        .lossy_utf8(true)
        .read_to_string()
        .unwrap_or_default();
    match serde_json::from_str::<Value>(&body) {
        Ok(v) => v["errors"]
            .as_array()
            .map(|e| {
                e.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default(),
        Err(_) => body.trim().to_string(),
    }
}

fn json_of(response: &mut Response<Body>, what: &str) -> Result<Value> {
    let body = response
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_string()
        .with_context(|| format!("reading the answer to {what}"))?;
    serde_json::from_str(&body).with_context(|| format!("the answer to {what} is not JSON"))
}

// [spec:ars:req:security.transit.origin]
/// How the client reaches OpenBao at an address `check_address` accepted;
/// `proxy` is the one the environment names, if any.
fn http_config(address: &Uri, proxy: Option<Proxy>) -> Config {
    let cleartext = address.scheme() == Some(&Scheme::HTTP);
    ureq::Agent::config_builder()
        // The system's trust store, so an OpenBao behind a private CA
        // installed on the machine is trusted without further options.
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        // A redirect is answered, never followed: following it would send
        // the token, or an AppRole login's secret id, wherever it points,
        // including to another host or over cleartext.
        .max_redirects(0)
        // Cleartext is only for this machine, so it goes there directly. A
        // proxy would carry the credentials off it, and would read
        // 127.0.0.1 as itself.
        .proxy(if cleartext { None } else { proxy })
        .http_status_as_error(false)
        .user_agent(concat!("bao-ssh-agent/", env!("CARGO_PKG_VERSION")))
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
}

impl OpenBao {
    pub fn new(address: &str, login: Login) -> Result<OpenBao> {
        let uri = check_address(address)?;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let config = http_config(&uri, Proxy::try_from_env());
        let token = match &login {
            Login::Token(token) => Some((token.clone(), None)),
            Login::AppRole { .. } => None,
        };
        Ok(OpenBao {
            http: ureq::Agent::new_with_config(config),
            address: address.trim_end_matches('/').to_string(),
            login,
            token: Mutex::new(token),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v1/{path}", self.address)
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.call(path, None)
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(path, Some(body))
    }

    /// Call OpenBao, logging in again once if an AppRole token is refused,
    /// and return the answer's `data`.
    fn call(&self, path: &str, body: Option<&Value>) -> Result<Value> {
        let method = if body.is_some() { "POST" } else { "GET" };
        let attempts = match self.login {
            Login::AppRole { .. } => 2,
            Login::Token(_) => 1,
        };
        for attempt in 1..=attempts {
            let token = self.token(attempt > 1)?;
            let url = self.url(path);
            let response = match body {
                None => self.http.get(&url).header("X-Vault-Token", &token).call(),
                Some(body) => self
                    .http
                    .post(&url)
                    .header("X-Vault-Token", &token)
                    .content_type("application/json")
                    .send(body.to_string()),
            };
            let mut response = response.with_context(|| format!("{method} {url}"))?;
            let status = response.status().as_u16();
            // A revoked or expired token: OpenBao says 403 for both.
            if status == 403 && attempt < attempts {
                continue;
            }
            if status == 204 {
                return Ok(Value::Null);
            }
            if status != 200 {
                bail!(
                    "OpenBao answered {status} to {method} {path}: {}",
                    errors(&mut response)
                );
            }
            return Ok(json_of(&mut response, path)?["data"].clone());
        }
        unreachable!("the last attempt always returns")
    }

    fn token(&self, refresh: bool) -> Result<String> {
        let mut current = self.token.lock().unwrap_or_else(|e| e.into_inner());
        if !refresh
            && let Some((token, renew_at)) = &*current
            && renew_at.is_none_or(|at| Instant::now() < at)
        {
            return Ok(token.clone());
        }
        let Login::AppRole { mount, file } = &self.login else {
            unreachable!("a given token is never refreshed")
        };

        let approle: AppRole = serde_json::from_slice(
            &fs::read(file).with_context(|| format!("reading {}", file.display()))?,
        )
        .with_context(|| {
            format!(
                "{}: not {{\"role_id\": …, \"secret_id\": …}}",
                file.display()
            )
        })?;
        let path = format!("auth/{mount}/login");
        let body = json!({ "role_id": approle.role_id, "secret_id": approle.secret_id });
        let mut response = self
            .http
            .post(&self.url(&path))
            .content_type("application/json")
            .send(body.to_string())
            .with_context(|| format!("logging in to {}", self.address))?;
        let status = response.status().as_u16();
        if status != 200 {
            bail!(
                "OpenBao refused the AppRole in {} ({status}): {}",
                file.display(),
                errors(&mut response)
            );
        }
        let answer = json_of(&mut response, &path)?;
        let token = answer["auth"]["client_token"]
            .as_str()
            .with_context(|| format!("no token from {path}"))?
            .to_string();
        let lease = Duration::from_secs(answer["auth"]["lease_duration"].as_u64().unwrap_or(0));
        let renew_at = (!lease.is_zero()).then(|| Instant::now() + lease * 2 / 3);
        *current = Some((token.clone(), renew_at));
        Ok(token)
    }
}

/// One Ed25519 key in the transit engine.
pub struct Transit {
    openbao: OpenBao,
    mount: String,
    key: String,
}

impl Transit {
    pub fn new(openbao: OpenBao, mount: &str, key: &str) -> Transit {
        Transit {
            openbao,
            mount: mount.to_string(),
            key: key.to_string(),
        }
    }

    /// `transit/<key>`, to say which key in messages.
    pub fn name(&self) -> String {
        format!("{}/{}", self.mount, self.key)
    }

    /// The key's latest version, and that version's public key.
    pub fn latest(&self) -> Result<(u64, [u8; 32])> {
        let path = format!("{}/keys/{}", self.mount, self.key);
        let data = self.openbao.get(&path)?;
        if data["type"] != "ed25519" {
            bail!(
                "{path} is a {} key; the ssh agent signs with ed25519 keys",
                data["type"]
            );
        }
        let version = data["latest_version"]
            .as_u64()
            .with_context(|| format!("{path}: no latest_version"))?;
        let public_key = data["keys"][version.to_string()]["public_key"]
            .as_str()
            .and_then(|key| STANDARD.decode(key).ok())
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .with_context(|| format!("{path}: no Ed25519 public key for version {version}"))?;
        Ok((version, public_key))
    }

    /// The Ed25519 signature of the key's version `version` over `data`.
    pub fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]> {
        let path = format!("{}/sign/{}", self.mount, self.key);
        let body = json!({ "input": STANDARD.encode(data), "key_version": version });
        let answer = self.openbao.post(&path, &body)?;
        answer["signature"]
            .as_str()
            .and_then(|s| s.strip_prefix(&format!("vault:v{version}:")))
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|s| <[u8; 64]>::try_from(s).ok())
            .with_context(|| format!("{path}: an unexpected signature"))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    use super::*;

    // [spec:ars:syn:security.transit.address+1/test]
    // [spec:ars:req:security.transit.origin/test]
    #[test]
    fn credentials_only_travel_over_tls_or_to_this_machine() {
        for good in [
            "https://vault.example",
            "https://vault.example:8200/",
            "https://vault.example/openbao",
            "http://127.0.0.1:8200",
            "http://127.0.0.1",
            "http://localhost:8200",
            "http://[::1]:8200",
        ] {
            assert!(check_address(good).is_ok(), "{good}");
        }
        for bad in [
            "vault.example",
            "vault.example:8200",
            "ftp://vault.example",
            "https://",
            "https://:8200",
            "http://vault.example",
            // A textual prefix of this machine, then someone else's host.
            "http://127.0.0.1:8200@vault.example",
            "http://localhost:8200@vault.example",
            "http://127.0.0.1.vault.example:8200",
            "http://localhost.vault.example",
            "http://[::2]:8200",
            "https://user@vault.example",
            "https://user:password@vault.example",
            "https://vault.example?x=1",
            "https://vault.example/#fragment",
            "https://vault.example#",
            "http://127.0.0.1:8200#@vault.example",
            "https://vault.example:",
            "https://vault.example:99999",
        ] {
            assert!(check_address(bad).is_err(), "{bad}");
        }
    }

    /// A server on this machine that answers its one request with a
    /// redirect to `location`, and hands back the request as it arrived.
    fn redirecting(status: u16, location: String) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            let mut request = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap();
                }
                request.push_str(&line);
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            request.push_str(&String::from_utf8(body).unwrap());
            write!(
                stream.get_mut(),
                "HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            request
        });
        (address, server)
    }

    /// Another origin, and whether anything reached it.
    fn elsewhere() -> (String, impl FnOnce() -> bool) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        (address, move || {
            listener.set_nonblocking(true).unwrap();
            !matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock)
        })
    }

    // [spec:ars:req:security.transit.origin/test]
    #[test]
    fn approle_logins_never_follow_a_redirect() {
        let file = std::env::temp_dir().join(format!("bao-ssh-agent-{}.json", std::process::id()));
        fs::write(
            &file,
            r#"{"role_id": "the-role", "secret_id": "the-secret"}"#,
        )
        .unwrap();
        for status in [302, 307] {
            let (other, reached) = elsewhere();
            let (address, server) = redirecting(status, format!("{other}/v1/auth/approle/login"));
            let login = Login::AppRole {
                mount: "approle".into(),
                file: file.clone(),
            };

            let error = OpenBao::new(&address, login)
                .unwrap()
                .get("transit/keys/ssh")
                .unwrap_err();

            let request = server.join().unwrap();
            assert!(
                request.starts_with("POST /v1/auth/approle/login "),
                "{request}"
            );
            assert!(request.contains("the-secret"), "{request}");
            assert!(!reached(), "the login followed a {status}");
            assert!(format!("{error:#}").contains("not followed"), "{error:#}");
        }
        fs::remove_file(&file).unwrap();
    }

    // [spec:ars:req:security.transit.origin/test]
    #[test]
    fn tokens_never_follow_a_redirect() {
        // ureq would follow both with the token: a 307 keeps the GET, and
        // a 303 turns the POST into one.
        for (status, post) in [(307, false), (303, true)] {
            let (other, reached) = elsewhere();
            let path = if post {
                "transit/sign/ssh"
            } else {
                "transit/keys/ssh"
            };
            let (address, server) = redirecting(status, format!("{other}/v1/{path}"));
            let openbao = OpenBao::new(&address, Login::Token("the-token".into())).unwrap();

            let error = if post {
                openbao.post(path, &json!({ "input": "" })).unwrap_err()
            } else {
                openbao.get(path).unwrap_err()
            };

            let request = server.join().unwrap().to_ascii_lowercase();
            assert!(request.contains(&format!(" /v1/{path} ")), "{request}");
            assert!(request.contains("x-vault-token: the-token"), "{request}");
            assert!(!reached(), "the token followed a {status}");
            assert!(format!("{error:#}").contains("not followed"), "{error:#}");
        }
    }

    // [spec:ars:req:security.transit.origin/test]
    #[test]
    fn cleartext_to_this_machine_bypasses_a_proxy() {
        let proxy = || Proxy::new("http://proxy.example:3128").ok();
        let local = check_address("http://127.0.0.1:8200").unwrap();
        let remote = check_address("https://vault.example").unwrap();
        assert!(http_config(&local, proxy()).proxy().is_none());
        assert!(http_config(&remote, proxy()).proxy().is_some());
        assert_eq!(http_config(&remote, None).max_redirects(), 0);
    }
}
