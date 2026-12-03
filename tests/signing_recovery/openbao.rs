use std::{
    fs::{self, File},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::config::SshAgent;
use bao_ssh_agent::{Login, OpenBao};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;

pub struct Server {
    child: Child,
    api: OpenBao,
    pub config: SshAgent,
    audit: PathBuf,
}

impl Server {
    pub fn start(root: &Path) -> Result<Self> {
        let executable = std::env::var_os("CRABAPPLE_TEST_OPENBAO")
            .context("CRABAPPLE_TEST_OPENBAO must name a local OpenBao executable")?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        drop(listener);
        let token = format!("disposable-signing-test-{}", std::process::id());
        let log = File::create(root.join("openbao.log"))?;
        let audit = root.join("openbao-audit.json");
        let configuration = root.join("openbao.hcl");
        fs::write(
            &configuration,
            format!(
                "audit \"file\" \"signing\" {{\n  options {{ file_path = {} }}\n}}\n",
                serde_json::to_string(&audit)?
            ),
        )?;
        let child = Command::new(executable)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root)
            .args([
                "server",
                "-dev",
                "-dev-no-store-token",
                &format!("-config={}", configuration.display()),
                &format!("-dev-listen-address={address}"),
                &format!("-dev-root-token-id={token}"),
                "-log-level=error",
            ])
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        let url = format!("http://{address}");
        let api = OpenBao::new(&url, Login::Token(token))?;
        let mut server = Self {
            child,
            api,
            config: SshAgent {
                openbao: url,
                key: "boot".into(),
                transit_mount: "transit".into(),
                approle_mount: "approle".into(),
                approle_file: root.join("host-approle.json"),
            },
            audit,
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if server.api.get("sys/health").is_ok() {
                break;
            }
            ensure!(
                server.child.try_wait()?.is_none(),
                "OpenBao exited during startup"
            );
            ensure!(Instant::now() < deadline, "OpenBao did not become ready");
            std::thread::sleep(Duration::from_millis(25));
        }
        server
            .api
            .post("sys/mounts/transit", &json!({"type":"transit"}))?;
        server
            .api
            .post("transit/keys/boot", &json!({"type":"ed25519"}))?;
        server.api.post(
            "sys/policies/acl/signing",
            &json!({"policy": r#"
path "transit/keys/boot" { capabilities = ["read"] }
path "transit/sign/boot" { capabilities = ["update"] }
"#}),
        )?;
        server
            .api
            .post("sys/auth/approle", &json!({"type":"approle"}))?;
        server.api.post(
            "auth/approle/role/signing",
            &json!({"token_policies":["signing"], "token_ttl":"1h"}),
        )?;
        let role = server.api.get("auth/approle/role/signing/role-id")?["role_id"].clone();
        let secret = server
            .api
            .post("auth/approle/role/signing/secret-id", &json!({}))?["secret_id"]
            .clone();
        fs::write(
            &server.config.approle_file,
            serde_json::to_vec(&json!({"role_id": role,"secret_id": secret}))?,
        )?;
        fs::set_permissions(
            &server.config.approle_file,
            fs::Permissions::from_mode(0o600),
        )?;
        Ok(server)
    }

    pub fn public_key(&self) -> Result<String> {
        use ssh_agent_lib::ssh_key::{
            PublicKey,
            public::{Ed25519PublicKey, KeyData},
        };
        let data = self.api.get("transit/keys/boot")?;
        let version = data["latest_version"]
            .as_u64()
            .context("missing key version")?;
        let bytes = STANDARD.decode(
            data["keys"][version.to_string()]["public_key"]
                .as_str()
                .context("missing public key")?,
        )?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid public key length"))?;
        Ok(PublicKey::new(KeyData::Ed25519(Ed25519PublicKey(bytes)), "guest-test").to_openssh()?)
    }

    pub fn signatures(&self) -> Result<usize> {
        let text = fs::read_to_string(&self.audit)?;
        let mut count = 0;
        for line in text
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
        {
            let record: serde_json::Value = serde_json::from_str(line)?;
            count += usize::from(
                record["type"] == "request" && record["request"]["path"] == "transit/sign/boot",
            );
        }
        Ok(count)
    }

    pub fn rotate(&self) -> Result<()> {
        self.api.post("transit/keys/boot/rotate", &json!({}))?;
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
