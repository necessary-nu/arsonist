//! Garage's admin API (v2), as the setup calls it: the [`Admin`] trait, the
//! answers it reads, and [`HttpAdmin`], which makes the calls over plain
//! HTTP with the node's admin token.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// How long to keep retrying while Garage's admin listener refuses
/// connections. The setup job starts once Garage serves S3, and Garage opens
/// the admin listener alongside it.
const CONNECT_BUDGET: Duration = Duration::from_secs(60);

/// A key's rights on a bucket, as Garage's admin API names them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Rights {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub owner: bool,
}

impl Rights {
    pub const NONE: Self = Self {
        read: false,
        write: false,
        owner: false,
    };

    pub fn any(self) -> bool {
        self.read || self.write || self.owner
    }

    /// What `self` holds beyond `other`: what a grant of `self` still has to
    /// add to a key holding `other`.
    pub fn without(self, other: Self) -> Self {
        Self {
            read: self.read && !other.read,
            write: self.write && !other.write,
            owner: self.owner && !other.owner,
        }
    }

    pub fn names(self) -> Vec<&'static str> {
        [
            (self.read, "read"),
            (self.write, "write"),
            (self.owner, "owner"),
        ]
        .into_iter()
        .filter_map(|(held, name)| held.then_some(name))
        .collect()
    }
}

/// A key as `GetKeyInfo` describes it, its secret shown.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    pub secret_access_key: Option<String>,
    #[serde(default)]
    pub permissions: KeyPermissions,
    #[serde(default)]
    pub buckets: Vec<KeyBucket>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPermissions {
    #[serde(default)]
    pub create_bucket: bool,
}

/// A bucket a key holds rights on, as `GetKeyInfo` lists it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyBucket {
    pub id: String,
    #[serde(default)]
    pub global_aliases: Vec<String>,
    #[serde(default)]
    pub local_aliases: Vec<String>,
    #[serde(default)]
    pub permissions: Rights,
}

/// A bucket as `GetBucketInfo` describes it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketInfo {
    pub id: String,
    #[serde(default)]
    pub keys: Vec<BucketKey>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketKey {
    pub access_key_id: String,
    #[serde(default)]
    pub permissions: Rights,
}

/// A node's role in a layout.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Role {
    pub id: String,
    pub zone: String,
    pub capacity: Option<u64>,
}

/// A change to a node's role that waits for the next layout version.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedRole {
    pub id: String,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub capacity: Option<u64>,
    #[serde(default)]
    pub remove: bool,
}

/// A cluster layout as `GetClusterLayout` describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Layout {
    pub version: u64,
    #[serde(default)]
    pub roles: Vec<Role>,
    #[serde(default)]
    pub staged_role_changes: Vec<StagedRole>,
}

/// The cluster's health as `GetClusterHealth` describes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    pub status: String,
    pub storage_nodes: usize,
    pub storage_nodes_up: usize,
    pub partitions: usize,
    pub partitions_quorum: usize,
}

impl Health {
    /// Whether every partition has a write quorum of nodes up.
    pub fn has_quorum(&self) -> bool {
        self.partitions > 0 && self.partitions_quorum == self.partitions
    }
}

/// The calls the setup makes on one node's admin API.
pub trait Admin {
    /// `GetNodeInfo` of the node answering: its node ID.
    fn node_id(&self) -> Result<String, String>;
    /// `ConnectClusterNodes`: each peer's error, `None` for one reached.
    fn connect(&self, peers: &[String]) -> Result<Vec<Option<String>>, String>;
    /// `GetClusterLayout`.
    fn layout(&self) -> Result<Layout, String>;
    /// `UpdateClusterLayout`: stage `roles`, with zone redundancy as high
    /// as the zones allow.
    fn stage(&self, roles: &[Role]) -> Result<Layout, String>;
    /// `ApplyClusterLayout`: the staged changes become layout `version`,
    /// which Garage takes only as the current version plus one.
    fn apply(&self, version: u64) -> Result<Layout, String>;
    /// `GetClusterHealth`.
    fn health(&self) -> Result<Health, String>;
    /// `GetKeyInfo` with the secret shown; `None` when Garage holds no such
    /// key.
    fn key(&self, id: &str) -> Result<Option<KeyInfo>, String>;
    /// `ImportKey`, kept under `name`. Garage refuses an ID it deleted once.
    fn import_key(&self, id: &str, secret: &str, name: &str) -> Result<(), String>;
    /// `UpdateKey`: take from the key the right to create buckets.
    fn deny_create_bucket(&self, id: &str) -> Result<(), String>;
    /// `GetBucketInfo` by global name; `None` when no bucket has it.
    fn bucket(&self, name: &str) -> Result<Option<BucketInfo>, String>;
    /// `CreateBucket`, with `name` as its global alias.
    fn create_bucket(&self, name: &str) -> Result<BucketInfo, String>;
    /// `AllowBucketKey`: adds `rights` to those `key` holds on the bucket.
    fn allow(&self, bucket: &str, key: &str, rights: Rights) -> Result<(), String>;
    /// `DenyBucketKey`: takes `rights` from `key`, leaving its others.
    fn deny(&self, bucket: &str, key: &str, rights: Rights) -> Result<(), String>;
}

/// Garage's admin API over plain HTTP, authenticated by its admin token.
pub struct HttpAdmin {
    agent: ureq::Agent,
    base: String,
    token: String,
}

/// A Garage admin API error body: `{"code": ..., "message": ...}`.
#[derive(Deserialize)]
struct ApiError {
    code: String,
    message: String,
}

/// One entry of `ConnectClusterNodes`' answer.
#[derive(Deserialize)]
struct Connected {
    success: bool,
    #[serde(default)]
    error: Option<String>,
}

impl HttpAdmin {
    /// `base` is the admin API's root, such as `http://object-store:3903`.
    pub fn new(base: &str, token: &str) -> Result<Self, String> {
        let rest = base.strip_prefix("http://").ok_or_else(|| {
            format!("admin URL {base:?} is not http://HOST:PORT: the admin API is reached inside the stack")
        })?;
        if rest.trim_end_matches('/').is_empty() || rest.trim_end_matches('/').contains('/') {
            return Err(format!("admin URL {base:?} is not http://HOST:PORT"));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(90)))
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            agent,
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
        })
    }

    /// Send one admin call, retrying only while the admin listener refuses
    /// connections. Answers the status and the body; the body of a failed
    /// call becomes Garage's own code and message.
    fn call(
        &self,
        endpoint: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        let mut url = format!("{}/v2/{endpoint}", self.base);
        for (i, (name, value)) in query.iter().enumerate() {
            url.push(if i == 0 { '?' } else { '&' });
            url.push_str(name);
            url.push('=');
            url.push_str(&encode(value));
        }
        let auth = format!("Bearer {}", self.token);
        let deadline = Instant::now() + CONNECT_BUDGET;
        let mut response = loop {
            let sent = match body {
                Some(body) => self
                    .agent
                    .post(&url)
                    .header("Authorization", &auth)
                    .send_json(body),
                None => self.agent.get(&url).header("Authorization", &auth).call(),
            };
            match sent {
                Ok(response) => break response,
                Err(e) if refused(&e) && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(e) => return Err(format!("{endpoint}: {e}")),
            }
        };
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("{endpoint}: {e}"))?;
        if (200..300).contains(&status) {
            let value = serde_json::from_str(&text)
                .map_err(|e| format!("{endpoint}: unexpected answer: {e}"))?;
            return Ok((status, value));
        }
        let error = serde_json::from_str::<ApiError>(&text).map_or_else(
            |_| json!({ "code": status.to_string(), "message": text }),
            |e| json!({ "code": e.code, "message": e.message }),
        );
        Ok((status, error))
    }

    /// The call's answer, or Garage's refusal as an error.
    fn expect(
        &self,
        endpoint: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let (status, value) = self.call(endpoint, query, body)?;
        if (200..300).contains(&status) {
            Ok(value)
        } else {
            Err(refusal(endpoint, &value))
        }
    }

    /// A `GetKeyInfo` or `GetBucketInfo` answer, `None` on Garage's
    /// not-found code.
    fn lookup<T: serde::de::DeserializeOwned>(
        &self,
        endpoint: &str,
        query: &[(&str, &str)],
        missing: &str,
    ) -> Result<Option<T>, String> {
        let (status, value) = self.call(endpoint, query, None)?;
        if status == 404 && value["code"] == missing {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(refusal(endpoint, &value));
        }
        parse(endpoint, value).map(Some)
    }

    fn rights(
        &self,
        endpoint: &str,
        bucket: &str,
        key: &str,
        rights: Rights,
    ) -> Result<(), String> {
        let body = json!({ "bucketId": bucket, "accessKeyId": key, "permissions": rights });
        self.expect(endpoint, &[], Some(&body)).map(drop)
    }
}

/// Whether a call failed because nothing listened yet.
fn refused(error: &ureq::Error) -> bool {
    match error {
        ureq::Error::Io(e) => matches!(
            e.kind(),
            ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
        ),
        ureq::Error::ConnectionFailed => true,
        _ => false,
    }
}

/// A query value, percent-encoded but for RFC 3986's unreserved characters.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn refusal(endpoint: &str, error: &Value) -> String {
    format!(
        "{endpoint}: {} ({})",
        error["message"].as_str().unwrap_or("refused"),
        error["code"].as_str().unwrap_or("?")
    )
}

/// An answer of the admin API as `T`.
fn parse<T: serde::de::DeserializeOwned>(endpoint: &str, value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|e| format!("{endpoint}: unexpected answer: {e}"))
}

impl Admin for HttpAdmin {
    fn node_id(&self) -> Result<String, String> {
        let answer = self.expect("GetNodeInfo", &[("node", "self")], None)?;
        let ids: Vec<&String> = answer["success"]
            .as_object()
            .map(|nodes| nodes.keys().collect())
            .unwrap_or_default();
        match ids.as_slice() {
            [id] => Ok((*id).clone()),
            _ => Err(format!("GetNodeInfo: unexpected answer: {answer}")),
        }
    }

    fn connect(&self, peers: &[String]) -> Result<Vec<Option<String>>, String> {
        let answer = self.expect("ConnectClusterNodes", &[], Some(&json!(peers)))?;
        let answers: Vec<Connected> = parse("ConnectClusterNodes", answer)?;
        Ok(answers
            .into_iter()
            .map(|a| (!a.success).then(|| a.error.unwrap_or_else(|| "not connected".to_string())))
            .collect())
    }

    fn layout(&self) -> Result<Layout, String> {
        parse(
            "GetClusterLayout",
            self.expect("GetClusterLayout", &[], None)?,
        )
    }

    fn stage(&self, roles: &[Role]) -> Result<Layout, String> {
        let roles: Vec<Value> = roles
            .iter()
            .map(|role| {
                json!({
                    "id": role.id,
                    "zone": role.zone,
                    "capacity": role.capacity,
                    "tags": [],
                })
            })
            .collect();
        let body = json!({ "roles": roles, "parameters": { "zoneRedundancy": "maximum" } });
        parse(
            "UpdateClusterLayout",
            self.expect("UpdateClusterLayout", &[], Some(&body))?,
        )
    }

    fn apply(&self, version: u64) -> Result<Layout, String> {
        let answer = self.expect(
            "ApplyClusterLayout",
            &[],
            Some(&json!({ "version": version })),
        )?;
        parse("ApplyClusterLayout", answer["layout"].clone())
    }

    fn health(&self) -> Result<Health, String> {
        parse(
            "GetClusterHealth",
            self.expect("GetClusterHealth", &[], None)?,
        )
    }

    fn key(&self, id: &str) -> Result<Option<KeyInfo>, String> {
        let query = [("id", id), ("showSecretKey", "true")];
        self.lookup("GetKeyInfo", &query, "NoSuchAccessKey")
    }

    fn import_key(&self, id: &str, secret: &str, name: &str) -> Result<(), String> {
        let body = json!({ "accessKeyId": id, "secretAccessKey": secret, "name": name });
        let (status, value) = self.call("ImportKey", &[], Some(&body))?;
        if status == 409 && value["code"] == "KeyAlreadyExists" {
            return Err(format!(
                "Garage deleted key {id} ({name}) once and never takes its ID again: make a new key"
            ));
        }
        if !(200..300).contains(&status) {
            return Err(refusal("ImportKey", &value));
        }
        Ok(())
    }

    fn deny_create_bucket(&self, id: &str) -> Result<(), String> {
        let body = json!({ "deny": { "createBucket": true } });
        self.expect("UpdateKey", &[("id", id)], Some(&body))
            .map(drop)
    }

    fn bucket(&self, name: &str) -> Result<Option<BucketInfo>, String> {
        self.lookup("GetBucketInfo", &[("globalAlias", name)], "NoSuchBucket")
    }

    fn create_bucket(&self, name: &str) -> Result<BucketInfo, String> {
        let value = self.expect("CreateBucket", &[], Some(&json!({ "globalAlias": name })))?;
        parse("CreateBucket", value)
    }

    fn allow(&self, bucket: &str, key: &str, rights: Rights) -> Result<(), String> {
        self.rights("AllowBucketKey", bucket, key, rights)
    }

    fn deny(&self, bucket: &str, key: &str, rights: Rights) -> Result<(), String> {
        self.rights("DenyBucketKey", bucket, key, rights)
    }
}
