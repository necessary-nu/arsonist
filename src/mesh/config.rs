//! The host configuration's `[mesh]` and `[networks.<name>]` tables: this
//! host's name among the hosts it shares stack networks with, those hosts,
//! and the networks themselves.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use arsonist_base::names::{MAX_POOL_NAME, valid_pool_name};
use arsonist_base::net::Subnet;
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, de};
use sha2::{Digest, Sha256};

use super::member::MemberName;

pub const DEFAULT_MESH_KEY_FILE: &str = "/etc/arsonist/mesh.key";
pub const DEFAULT_MESH_PORT: u16 = 7843;

/// `[mesh]`: who this host is to the other hosts, and who they are.
// [spec:ars:def:mesh.name]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mesh {
    pub name: String,
    #[serde(default = "default_key_file")]
    pub key_file: PathBuf,
    /// The UDP port direct paths reach this host on.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Self-hosted iroh relays. Empty: direct paths only.
    #[serde(default)]
    pub relays: Vec<RelayUrl>,
    /// The CA certificate, in PEM, that relays' TLS certificates must chain
    /// to: the only roots the mesh trusts them against. Required with
    /// `relays`.
    #[serde(default)]
    pub relay_ca: Option<PathBuf>,
    /// Every other host, under the one name the mesh knows its key by.
    #[serde(default)]
    pub hosts: IndexMap<String, EndpointId>,
    /// UDP addresses other hosts may be reached at directly. Without a
    /// relay to introduce two hosts, one of them must list the other here.
    #[serde(default)]
    pub addresses: IndexMap<String, Vec<SocketAddr>>,
}

fn default_key_file() -> PathBuf {
    PathBuf::from(DEFAULT_MESH_KEY_FILE)
}

/// Whether Linux, where the mesh runs, reads `path` as absolute. Every host
/// parses `[mesh]`, and `Path::is_absolute` on Windows wants a drive.
fn linux_absolute(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().first() == Some(&b'/')
}

fn default_port() -> u16 {
    DEFAULT_MESH_PORT
}

/// An iroh EndpointId, the public half of a host's Ed25519 mesh key, in
/// the form iroh-base's `PublicKey` displays it and `arsonist mesh id`
/// prints it: 64 lowercase hex digits. iroh also parses a 52-character
/// base32 form, which configurations do not use, so that each key has one
/// spelling. Whether the bytes are a point on the curve is left to iroh
/// when the mesh starts.
// [spec:ars:def:mesh.name]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EndpointId([u8; 32]);

impl EndpointId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

// [spec:ars:def:mesh.name]
impl FromStr for EndpointId {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<EndpointId> {
        let mut id = [0u8; 32];
        let digits = text.as_bytes();
        let decoded = digits.len() == 64
            && digits.chunks(2).zip(&mut id).all(|(pair, byte)| {
                match (hex_digit(pair[0]), hex_digit(pair[1])) {
                    (Some(high), Some(low)) => {
                        *byte = high << 4 | low;
                        true
                    }
                    _ => false,
                }
            });
        if !decoded {
            bail!(
                "{text:?} is not an EndpointId: 64 lowercase hex digits, as `arsonist mesh id` prints"
            );
        }
        Ok(EndpointId(id))
    }
}

impl fmt::Display for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "EndpointId({self})")
    }
}

/// An `https://` URL of a self-hosted iroh relay. The mesh parses it in
/// full when it starts; this refuses what can never be one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayUrl(String);

impl RelayUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RelayUrl {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<RelayUrl> {
        let rest = text
            .strip_prefix("https://")
            .with_context(|| format!("{text:?} is not an https:// URL"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            bail!("{text:?}: name the relay's host, and no credentials");
        }
        if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
            bail!("{text:?} has spaces or control characters");
        }
        Ok(RelayUrl(text.to_string()))
    }
}

macro_rules! deserialize_via_str {
    ($($t:ty),*) => {$(
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                text.parse()
                    .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
            }
        }
    )*};
}

deserialize_via_str!(EndpointId, RelayUrl);

impl Mesh {
    // [spec:ars:def:mesh.name]
    pub fn knows(&self, host: &str) -> bool {
        host == self.name || self.hosts.contains_key(host)
    }

    /// The one name the mesh knows the host holding `id` by.
    // [spec:ars:def:mesh.name]
    pub fn host_named(&self, id: &EndpointId) -> Option<&str> {
        self.hosts
            .iter()
            .find(|(_, held)| *held == id)
            .map(|(name, _)| name.as_str())
    }

    // [spec:ars:def:mesh.name]
    // [spec:ars:def:mesh.addresses]
    // [spec:ars:req:mesh.relays+2]
    fn validate(&self) -> Result<()> {
        if !valid_pool_name(&self.name) {
            bail!(
                "mesh.name: {:?} is not a host name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens",
                self.name
            );
        }
        if !linux_absolute(&self.key_file) {
            bail!(
                "mesh.key_file: {} must be absolute",
                self.key_file.display()
            );
        }
        if self.port == 0 {
            bail!("mesh.port: a UDP port from 1 through 65535");
        }
        for (i, relay) in self.relays.iter().enumerate() {
            if self.relays[..i].contains(relay) {
                bail!("mesh.relays: {} is listed twice", relay.as_str());
            }
        }
        match &self.relay_ca {
            Some(ca) if !linux_absolute(ca) => {
                bail!("mesh.relay_ca: {} must be absolute", ca.display())
            }
            None if !self.relays.is_empty() => {
                bail!("mesh.relays: set mesh.relay_ca, the CA relays are trusted against")
            }
            _ => {}
        }
        for (host, addresses) in &self.addresses {
            if !self.hosts.contains_key(host) {
                bail!("mesh.addresses.{host}: {host} is not one of [mesh.hosts]");
            }
            if addresses.is_empty() {
                bail!("mesh.addresses.{host}: list at least one address, or leave the host out");
            }
            if let Some(port0) = addresses.iter().find(|a| a.port() == 0) {
                bail!("mesh.addresses.{host}: {port0} has no port");
            }
        }
        for (i, (host, id)) in self.hosts.iter().enumerate() {
            let field = format!("mesh.hosts.{host}");
            if !valid_pool_name(host) {
                bail!(
                    "{field}: host names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
                );
            }
            if *host == self.name {
                bail!("{field}: this is the host's own name; [mesh.hosts] lists the others");
            }
            if let Some((other, _)) = self.hosts.iter().take(i).find(|(_, held)| *held == id) {
                bail!("{field}: {id} is already {other}'s; each host has one name");
            }
        }
        Ok(())
    }
}

/// Whether a network's traffic may take a relay path between two hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// Only while the connection's selected path is a direct IP path.
    Direct,
    /// A relay path when there is no direct one.
    Any,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Transport::Direct => "direct",
            Transport::Any => "any",
        })
    }
}

/// `[networks.<name>]`, the same on every host it lists.
// [spec:ars:syn:network.definition]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDefinition {
    pub subnet: Subnet,
    pub transport: Transport,
    /// Each member host's mesh name, and the block of `subnet` it assigns
    /// its members' addresses in.
    pub hosts: IndexMap<String, Subnet>,
    /// Names with no host part, each for the member or members it maps to,
    /// so that a stack file need not say which host a member runs on. Only
    /// this table gives them, never a peer's announcement.
    // [spec:ars:req:network.aliases]
    // [spec:ars:syn:network.balanced]
    #[serde(default)]
    pub names: IndexMap<String, Named>,
}

/// What a network's `names` table maps a name to: one member, or, for a
/// balanced name, a list of them.
// [spec:ars:req:network.aliases]
// [spec:ars:syn:network.balanced]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    Member(MemberName),
    Balanced(Vec<MemberName>),
}

impl Named {
    pub fn members(&self) -> &[MemberName] {
        match self {
            Named::Member(member) => std::slice::from_ref(member),
            Named::Balanced(members) => members,
        }
    }
}

/// A name that stands for one member; a balanced name is always a list.
impl FromStr for Named {
    type Err = anyhow::Error;

    fn from_str(member: &str) -> Result<Named> {
        Ok(Named::Member(member.parse()?))
    }
}

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let names: Vec<String> = self.members().iter().map(MemberName::to_string).collect();
        f.write_str(&names.join(", "))
    }
}

impl<'de> Deserialize<'de> for Named {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Named;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a member name like \"fdb.arson-1\", or a list of them")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> std::result::Result<Named, E> {
                text.parse()
                    .map_err(|e: anyhow::Error| E::custom(format!("{e:#}")))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut list: A,
            ) -> std::result::Result<Named, A::Error> {
                let mut members = vec![];
                while let Some(member) = list.next_element()? {
                    members.push(member);
                }
                Ok(Named::Balanced(members))
            }
        }
        d.deserialize_any(Visitor)
    }
}

impl NetworkDefinition {
    pub fn block(&self, host: &str) -> Option<Subnet> {
        self.hosts.get(host).copied()
    }

    /// The host whose block holds `address`.
    // [spec:ars:syn:network.definition]
    pub fn owner(&self, address: Ipv4Addr) -> Option<&str> {
        self.hosts
            .iter()
            .find(|(_, block)| block.contains(address))
            .map(|(host, _)| host.as_str())
    }

    /// What `name` stands for, if the `names` table maps it.
    // [spec:ars:req:network.aliases]
    pub fn named(&self, name: &str) -> Option<&Named> {
        self.names.get(name)
    }

    /// Each balanced name, with the members it lists.
    // [spec:ars:syn:network.balanced]
    pub fn balanced(&self) -> impl Iterator<Item = (&str, &[MemberName])> {
        self.names.iter().filter_map(|(name, named)| match named {
            Named::Balanced(members) => Some((name.as_str(), members.as_slice())),
            Named::Member(_) => None,
        })
    }

    /// Whether a balanced name lists `member`.
    // [spec:ars:syn:network.balanced]
    pub fn balances(&self, member: &MemberName) -> bool {
        self.balanced().any(|(_, members)| members.contains(member))
    }

    /// The names the `names` table maps to `member` alone.
    // [spec:ars:req:network.aliases]
    pub fn names_of<'a>(&'a self, member: &'a MemberName) -> impl Iterator<Item = &'a str> {
        self.names
            .iter()
            .filter(move |(_, target)| matches!(target, Named::Member(m) if m == member))
            .map(|(name, _)| name.as_str())
    }

    /// What two hosts compare to agree on the network: SHA-256 over its
    /// subnet, transport, hosts and names, the hosts and the names each
    /// sorted so that their order in the file does not matter. A network
    /// without names hashes as hosts that know no names table hash it, so
    /// they still agree. A balanced name's members are sorted too. It does
    /// not cover the network's name, which the comparison pairs digests by.
    // [spec:ars:syn:network.definition]
    // [spec:ars:req:network.agreement+1]
    // [spec:ars:syn:network.balanced]
    pub fn digest(&self) -> [u8; 32] {
        let mut hosts: Vec<(&String, &Subnet)> = self.hosts.iter().collect();
        hosts.sort_by_key(|(host, _)| *host);
        let mut names: Vec<(&String, &Named)> = self.names.iter().collect();
        names.sort_by_key(|(name, _)| *name);
        let mut text = format!(
            "arsonist network 1\nsubnet {}\ntransport {}\n",
            self.subnet, self.transport
        );
        for (host, block) in hosts {
            text += &format!("host {host} {block}\n");
        }
        for (name, named) in names {
            match named {
                Named::Member(member) => text += &format!("name {name} {member}\n"),
                Named::Balanced(members) => {
                    let mut members: Vec<String> =
                        members.iter().map(MemberName::to_string).collect();
                    members.sort();
                    text += &format!("balanced {name} {}\n", members.join(" "));
                }
            }
        }
        Sha256::digest(text.as_bytes()).into()
    }

    // [spec:ars:syn:network.definition]
    fn validate(&self, field: &str, mesh: &Mesh) -> Result<()> {
        if self.hosts.is_empty() {
            bail!("{field}.hosts: list each member host's name and block");
        }
        for (i, (host, block)) in self.hosts.iter().enumerate() {
            let at = format!("{field}.hosts.{host}");
            if !mesh.knows(host) {
                bail!(
                    "{at}: {host} is neither this host ({}) nor one of [mesh.hosts]",
                    mesh.name
                );
            }
            if block.prefix() < self.subnet.prefix() || !self.subnet.contains(block.base()) {
                bail!("{at}: {block} is not inside the subnet {}", self.subnet);
            }
            let overlapped = self.hosts.iter().take(i).find(|(_, b)| b.overlaps(block));
            if let Some((other, theirs)) = overlapped {
                bail!("{at}: {block} overlaps {other}'s block {theirs}");
            }
        }
        self.validate_names(field)
    }

    /// Each name is a pool name, so it has no dot and never reads as a
    /// member name, is not `localhost`, and maps to a member on a host the
    /// network lists, or to a list of such members, none twice. TOML refuses
    /// a name given twice.
    // [spec:ars:req:network.aliases]
    // [spec:ars:syn:network.balanced]
    fn validate_names(&self, field: &str) -> Result<()> {
        for (name, named) in &self.names {
            let at = format!("{field}.names.{name}");
            if !valid_pool_name(name) {
                bail!(
                    "{at}: {name:?} is not a name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens, with no dot"
                );
            }
            if name == "localhost" {
                bail!("{at}: localhost is every unit's own name");
            }
            let members = named.members();
            if members.is_empty() {
                bail!("{at}: list at least one member");
            }
            for (i, member) in members.iter().enumerate() {
                if !self.hosts.contains_key(&member.host) {
                    bail!(
                        "{at}: {member} is on {}, which the network's hosts do not list",
                        member.host
                    );
                }
                if members[..i].contains(member) {
                    bail!("{at}: {member} is listed twice");
                }
            }
        }
        Ok(())
    }
}

/// Checks `[mesh]` and every `[networks.<name>]` against each other and
/// against `taken`, the host's other subnets by field. Whether the host
/// already routes a network's subnet is for `stack up` and the mesh to
/// check.
// [spec:ars:def:mesh.name]
// [spec:ars:syn:network.definition]
pub fn validate(
    mesh: Option<&Mesh>,
    networks: &IndexMap<String, NetworkDefinition>,
    taken: &[(&str, Subnet)],
) -> Result<()> {
    if let Some(mesh) = mesh {
        mesh.validate()?;
    }
    let Some((first, _)) = networks.first() else {
        return Ok(());
    };
    let mesh =
        mesh.with_context(|| format!("networks.{first}: networks need [mesh] to name this host"))?;
    let mut subnets: Vec<(String, Subnet)> =
        taken.iter().map(|(f, s)| (f.to_string(), *s)).collect();
    for (name, network) in networks {
        let field = format!("networks.{name}");
        if !valid_pool_name(name) {
            bail!(
                "{field}: network names are up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            );
        }
        network.validate(&field, mesh)?;
        if let Some((other, s)) = subnets.iter().find(|(_, s)| s.overlaps(&network.subnet)) {
            bail!("{field}.subnet: {} overlaps {other} {s}", network.subnet);
        }
        subnets.push((format!("{field}.subnet"), network.subnet));
    }
    Ok(())
}

/// `[mesh]` and `[networks]` as tests write them.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Tables {
        pub mesh: Mesh,
        #[serde(default)]
        pub networks: IndexMap<String, NetworkDefinition>,
    }

    pub fn parse(text: &str) -> Result<Tables> {
        let tables: Tables = toml::from_str(text)?;
        validate(Some(&tables.mesh), &tables.networks, &[])?;
        Ok(tables)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;
    use arsonist_base::testing::Rng;

    use super::testing::{Tables, parse};
    use super::*;

    const ARSON_2: &str = "b21a4c9e0f6d3a7b8c1e2d4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d69d";
    const ARSON_3: &str = "c4e1d2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90a1b202";
    const DESIGN: &str = "subnet = \"10.77.0.0/24\"\ntransport = \"direct\"\nhosts = { arson-1 = \"10.77.0.0/28\", arson-2 = \"10.77.0.16/28\", arson-3 = \"10.77.0.32/28\" }";

    /// Texts of tables, each with why it was refused, or that it was not.
    type Refusals = Vec<(&'static str, String)>;

    fn refusals<const N: usize>(cases: [(String, &'static str); N]) -> Refusals {
        let refused = |text: String| match parse(&text) {
            Ok(_) => format!("taken: {text}"),
            Err(e) => format!("{e:#}"),
        };
        cases.map(|(text, why)| (why, refused(text))).into()
    }

    fn each_says_why(refusals: Refusals) -> Result<()> {
        for (why, said) in &refusals {
            ensure!(said.contains(why), "{why}: {said}");
        }
        Ok(())
    }

    /// arson-1, which knows arson-2 and arson-3, then `rest`, which starts
    /// with a table header.
    fn host(rest: &str) -> String {
        format!(
            "[mesh]\nname = \"arson-1\"\n[mesh.hosts]\narson-2 = \"{ARSON_2}\"\narson-3 = \"{ARSON_3}\"\n{rest}"
        )
    }

    fn network(fields: &str) -> String {
        host(&format!("[networks.fdb]\n{fields}\n"))
    }

    fn named(names: &str) -> String {
        network(&format!("{DESIGN}\nnames = {{ {names} }}"))
    }

    fn fdb(text: &str) -> Result<NetworkDefinition> {
        let Tables { mut networks, .. } = parse(text)?;
        networks.swap_remove("fdb").context("no network fdb")
    }

    fn hex(digest: [u8; 32]) -> String {
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The pool name syntax, stated independently of `valid_pool_name`.
    fn pool_name_oracle(name: &str) -> bool {
        (1..=32).contains(&name.len())
            && !name.starts_with('-')
            && !name.ends_with('-')
            && !name.contains("--")
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    }

    // [spec:ars:def:mesh.name/test]
    #[test]
    fn endpoint_ids_are_64_lowercase_hex_digits() -> Result<()> {
        struct Read {
            /// The digits given, those printed back, and the bytes between.
            printed: Vec<(String, String, String)>,
            misjudged: Vec<String>,
            base32: Option<String>,
            uppercase_taken: bool,
            in_a_table: Refusals,
        }
        fn read() -> Read {
            let id = |text: &str| text.parse::<EndpointId>();
            let mut rng = Rng::new(41);
            let mut printed = vec![];
            for _ in 0..500 {
                let text = hex(std::array::from_fn(|_| rng.below(256) as u8));
                let read = id(&text).expect("64 digits");
                printed.push((text, format!("{read} {read:?}"), hex(*read.as_bytes())));
            }
            let mut misjudged = vec![];
            for _ in 0..3000 {
                let mut text = rng.string(b"0123456789abcdefABCDEFxz", 66);
                if rng.chance(50) {
                    text += &ARSON_2[text.len().min(64)..];
                }
                let digits = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
                let oracle = text.len() == 64 && text.bytes().all(digits);
                if id(&text).is_ok() != oracle {
                    misjudged.push(text);
                }
            }
            let base32 = "wiveyy37a5pfnf4adlxv2uyuqyogqxjyfo4bc2v4mbcvqjxrbmkq";
            let short = host("").replace(ARSON_2, "b21a...9d");
            Read {
                printed,
                misjudged,
                base32: id(base32).err().map(|e| e.to_string()),
                uppercase_taken: id(&ARSON_2.to_uppercase()).is_ok(),
                in_a_table: refusals([
                    (short.clone(), "arson-2 = \"b21a...9d\""),
                    (short, "not an EndpointId"),
                ]),
            }
        }
        fn check(
            Read {
                printed,
                misjudged,
                base32,
                uppercase_taken,
                in_a_table,
            }: Read,
        ) -> Result<()> {
            for (given, shown, bytes) in printed {
                ensure!(shown == format!("{given} EndpointId({given})"), "{shown}");
                ensure!(bytes == given, "{bytes}");
            }
            ensure!(misjudged.is_empty(), "{misjudged:?}");
            // iroh's spelling of a key is refused, so each key has one.
            let why = base32.context("the base32 spelling was taken")?;
            ensure!(why.contains("64 lowercase hex digits"), "{why}");
            ensure!(!uppercase_taken);
            each_says_why(in_a_table)
        }
        check(read())
    }

    // [spec:ars:def:mesh.name/test]
    // [spec:ars:syn:network.definition/test]
    #[test]
    fn host_and_network_names_follow_pool_syntax() -> Result<()> {
        fn misjudged() -> Vec<String> {
            let mut rng = Rng::new(43);
            let mut wrong = vec![];
            for _ in 0..1500 {
                let name = rng.string(b"abz09-_A.", 34);
                let valid = pool_name_oracle(&name);
                let own = host("").replace("name = \"arson-1\"", &format!("name = {name:?}"));
                let other = host("").replace("arson-3 =", &format!("{name:?} ="));
                let net = network(DESIGN).replace("networks.fdb", &format!("networks.{name:?}"));
                for (field, text, taken) in [
                    ("mesh.name", own, valid),
                    ("mesh.hosts", other, valid && name != "arson-1"),
                    ("networks", net, valid),
                ] {
                    if parse(&text).is_ok() != taken {
                        wrong.push(format!("{field} {name:?}"));
                    }
                }
            }
            wrong
        }
        fn check(misjudged: Vec<String>) -> Result<()> {
            ensure!(misjudged.is_empty(), "{misjudged:?}");
            Ok(())
        }
        check(misjudged())
    }

    // [spec:ars:def:mesh.name/test]
    // [spec:ars:def:mesh.addresses/test]
    // [spec:ars:req:mesh.relays+2/test]
    #[test]
    fn mesh_tables_that_cannot_work_are_refused() -> Result<()> {
        struct Read {
            refused: Refusals,
            relays: Result<Vec<RelayUrl>, String>,
            addresses: Result<String, String>,
        }
        fn read() -> Read {
            let mesh =
                |fields: &str| host("").replace("[mesh.hosts]", &format!("{fields}\n[mesh.hosts]"));
            let at = |addresses: &str| host(&format!("[mesh.addresses]\n{addresses}\n"));
            let refused = refusals([
                (
                    mesh("key_file = \"mesh.key\""),
                    "mesh.key_file: mesh.key must be absolute",
                ),
                (mesh("port = 0"), "mesh.port"),
                (
                    mesh("relays = [\"https://relay.example.org\"]"),
                    "mesh.relays: set mesh.relay_ca",
                ),
                (
                    mesh("relay_ca = \"ca.pem\""),
                    "mesh.relay_ca: ca.pem must be absolute",
                ),
                (
                    at("arson-4 = [\"192.0.2.1:7843\"]"),
                    "mesh.addresses.arson-4: arson-4 is not one of [mesh.hosts]",
                ),
                (
                    at("arson-2 = []"),
                    "mesh.addresses.arson-2: list at least one address",
                ),
                (at("arson-2 = [\"192.0.2.1:0\"]"), "192.0.2.1:0 has no port"),
                (at("arson-2 = [\"192.0.2.1\"]"), "invalid socket address"),
                (mesh("port = 70000"), "expected u16"),
                (
                    mesh("relays = [\"http://relay.example.org\"]"),
                    "not an https:// URL",
                ),
                (mesh("relays = [\"https://\"]"), "name the relay's host"),
                (
                    mesh("relays = [\"https://u:p@relay.example.org\"]"),
                    "no credentials",
                ),
                (mesh("relays = [\"https://relay .example.org\"]"), "spaces"),
                (
                    mesh("relays = [\"https://r.example.org\", \"https://r.example.org\"]"),
                    "listed twice",
                ),
                (mesh("colour = \"red\""), "colour"),
                (
                    host("").replace("arson-3 =", "arson-1 ="),
                    "mesh.hosts.arson-1: this is the host's own name",
                ),
                (
                    host("").replace(ARSON_3, ARSON_2),
                    "mesh.hosts.arson-3: b21a4c9e",
                ),
                (host("").replace("name = \"arson-1\"\n", ""), "name"),
            ]);
            let relayed = mesh(
                "relays = [\"https://relay.example.org:8443/x?y#z\"]\nrelay_ca = \"/etc/ca.pem\"",
            );
            let listed = at("arson-2 = [\"192.0.2.1:7843\", \"[2001:db8::1]:7843\"]");
            let read = |text: &str| parse(text).map_err(|e| format!("{e:#}"));
            Read {
                refused,
                relays: read(&relayed).map(|t| t.mesh.relays),
                addresses: read(&listed).map(|t| t.mesh.addresses["arson-2"][1].to_string()),
            }
        }
        fn check(
            Read {
                refused,
                relays,
                addresses,
            }: Read,
        ) -> Result<()> {
            let relays = relays.map_err(anyhow::Error::msg)?;
            ensure!(relays.len() == 1, "{relays:?}");
            ensure!(relays[0].as_str() == "https://relay.example.org:8443/x?y#z");
            let address = addresses.map_err(anyhow::Error::msg)?;
            ensure!(address == "[2001:db8::1]:7843", "{address}");
            each_says_why(refused)
        }
        check(read())
    }

    // [spec:ars:syn:network.definition/test]
    #[test]
    fn network_tables_that_cannot_work_are_refused() -> Result<()> {
        fn refused() -> Refusals {
            let blocks = |b: &str| {
                network(&format!(
                    "subnet = \"10.77.0.0/24\"\ntransport = \"any\"\nhosts = {{ {b} }}"
                ))
            };
            let other = "[networks.other]\nsubnet = \"10.77.0.128/25\"\ntransport = \"any\"\nhosts = { arson-1 = \"10.77.0.128/28\" }\n";
            refusals([
                (blocks(""), "networks.fdb.hosts: list each member host"),
                (
                    blocks("arson-4 = \"10.77.0.0/28\""),
                    "arson-4 is neither this host (arson-1) nor",
                ),
                (
                    blocks("arson-1 = \"10.77.1.0/28\""),
                    "10.77.1.0/28 is not inside the subnet",
                ),
                (blocks("arson-1 = \"10.77.0.0/23\""), "is not inside"),
                (blocks("arson-1 = \"10.77.0.0/31\""), "/8 to /30"),
                (blocks("arson-1 = \"10.77.0.4/28\""), "not aligned"),
                (
                    blocks("arson-1 = \"10.77.0.0/27\", arson-2 = \"10.77.0.16/28\""),
                    "hosts.arson-2: 10.77.0.16/28 overlaps arson-1's block 10.77.0.0/27",
                ),
                (network(&DESIGN.replace("direct", "relay")), "relay"),
                (
                    network(&DESIGN.replace("transport = \"direct\"\n", "")),
                    "transport",
                ),
                (network(&format!("{DESIGN}\nmtu = 1400")), "mtu"),
                (
                    network(DESIGN) + other,
                    "networks.other.subnet: 10.77.0.128/25 overlaps networks.fdb.subnet",
                ),
            ])
        }
        each_says_why(refused())
    }

    // [spec:ars:syn:network.definition/test]
    #[test]
    fn blocks_must_fit_the_subnet_without_overlap() -> Result<()> {
        struct Drawn {
            misjudged: Vec<String>,
            taken: usize,
        }
        fn draw() -> Drawn {
            let mut rng = Rng::new(47);
            let (mut misjudged, mut taken) = (vec![], 0);
            for _ in 0..2000 {
                let mut listed: Vec<(&str, u32, u32)> = vec![];
                for host in ["arson-1", "arson-2", "arson-3"] {
                    if !rng.chance(70) {
                        continue;
                    }
                    let prefix = 23 + rng.below(8) as u32;
                    let size = 1u32 << (32 - prefix);
                    let base = 0x0A4D_0000 + (rng.below(600) as u32 / size) * size;
                    listed.push((host, base, prefix));
                }
                let addresses =
                    |(_, base, prefix): &(&str, u32, u32)| *base..*base + (1 << (32 - prefix));
                let inside = |b| addresses(b).all(|a| a >> 8 == 0x0A4D00);
                let clear = |i: usize, a| {
                    let mut others = listed[..i].iter();
                    others.all(|b| !addresses(b).any(|x| addresses(a).contains(&x)))
                };
                let ok = !listed.is_empty()
                    && listed.iter().all(inside)
                    && listed.iter().enumerate().all(|(i, a)| clear(i, a));
                let blocks: Vec<String> = listed
                    .iter()
                    .map(|(h, b, p)| format!("{h} = \"{}/{p}\"", Ipv4Addr::from(*b)))
                    .collect();
                let text = network(&format!(
                    "subnet = \"10.77.0.0/24\"\ntransport = \"direct\"\nhosts = {{ {} }}",
                    blocks.join(", ")
                ));
                let read = parse(&text).is_ok();
                taken += usize::from(read);
                if read != ok {
                    misjudged.push(blocks.join(", "));
                }
            }
            Drawn { misjudged, taken }
        }
        fn check(Drawn { misjudged, taken }: Drawn) -> Result<()> {
            ensure!(misjudged.is_empty(), "{misjudged:?}");
            ensure!((100..1900).contains(&taken), "{taken} of 2000 were taken");
            Ok(())
        }
        check(draw())
    }

    // [spec:ars:req:network.aliases/test]
    #[test]
    fn names_map_to_members_of_listed_hosts() -> Result<()> {
        struct Read {
            named: Vec<(&'static str, Option<String>)>,
            of_fdb: Vec<String>,
            of_stranger: usize,
            without_a_table: usize,
            refused: Refusals,
        }
        fn read() -> Read {
            let table =
                named("fdb = \"fdb.arson-1\", db = \"fdb.arson-1\", fdb3 = \"fdb-3.arson-3\"");
            let names = fdb(&table).expect("the names");
            let of = |member: &str| -> Vec<String> {
                let member = member.parse().expect("a member name");
                names.names_of(&member).map(String::from).collect()
            };
            // arson-2 is on the mesh, but this network does not list it.
            let narrow = DESIGN.replace(", arson-2 = \"10.77.0.16/28\"", "");
            Read {
                named: ["fdb", "fdb3", "fdb.arson-1", "nope"]
                    .map(|name| (name, names.named(name).map(Named::to_string)))
                    .into(),
                of_fdb: of("fdb.arson-1"),
                of_stranger: of("x.arson-2").len(),
                without_a_table: fdb(&network(DESIGN)).expect("the design").names.len(),
                refused: refusals([
                    (
                        named("\"f.db\" = \"fdb.arson-1\""),
                        "networks.fdb.names.f.db: \"f.db\" is not a name",
                    ),
                    (named("Fdb = \"fdb.arson-1\""), "\"Fdb\" is not a name"),
                    (named("fdb- = \"fdb.arson-1\""), "with no dot"),
                    (
                        named("localhost = \"fdb.arson-1\""),
                        "networks.fdb.names.localhost: localhost is every unit's own name",
                    ),
                    (
                        named("fdb = \"fdb.arson-4\""),
                        "networks.fdb.names.fdb: fdb.arson-4 is on arson-4, which the network's hosts do not list",
                    ),
                    (
                        named("fdb = \"fdb\""),
                        "\"fdb\" is not a member name like fdb.arson-1",
                    ),
                    (named("fdb = \"Fdb.arson-1\""), "is not a member name"),
                    (
                        named("fdb = \"fdb.arson-1\", fdb = \"x.arson-2\""),
                        "duplicate key",
                    ),
                    (named("f.db = \"fdb.arson-1\""), "names"),
                    (named("fdb = 1"), "names"),
                    (
                        network(&format!("{narrow}\nnames = {{ x = \"x.arson-2\" }}")),
                        "x.arson-2 is on arson-2, which the network's",
                    ),
                ]),
            }
        }
        fn check(
            Read {
                named,
                of_fdb,
                of_stranger,
                without_a_table,
                refused,
            }: Read,
        ) -> Result<()> {
            let member = |text: &str| Some(text.to_string());
            let expected = [
                ("fdb", member("fdb.arson-1")),
                ("fdb3", member("fdb-3.arson-3")),
                ("fdb.arson-1", None),
                ("nope", None),
            ];
            ensure!(named == expected, "{named:?}");
            ensure!(of_fdb == ["db", "fdb"], "{of_fdb:?}");
            ensure!(of_stranger == 0 && without_a_table == 0);
            each_says_why(refused)
        }
        check(read())
    }

    // [spec:ars:syn:network.balanced/test]
    #[test]
    fn a_name_may_list_several_members() -> Result<()> {
        struct Parsed {
            balanced: Vec<(String, String)>,
            single: Vec<String>,
            listed: bool,
            order_matters: bool,
            one_reads_as_a_name: bool,
            digest: String,
            refused: Refusals,
        }
        fn read() -> Parsed {
            let read = || -> Result<Parsed> {
                let fdb = |names: &str| fdb(&named(names));
                let design = fdb("db = [\"fdb.arson-1\", \"fdb.arson-3\"], one = \"fdb.arson-1\"")?;
                let turned = fdb("one = \"fdb.arson-1\", db = [\"fdb.arson-3\", \"fdb.arson-1\"]")?;
                let member: MemberName = "fdb.arson-1".parse()?;
                let only = fdb("db = [\"fdb.arson-1\"]")?.digest();
                let digest = design.digest();
                Ok(Parsed {
                    balanced: design
                        .balanced()
                        .map(|(name, _)| (name.into(), design.names[name].to_string()))
                        .collect(),
                    single: design.names_of(&member).map(String::from).collect(),
                    listed: design.balances(&member) && !design.balances(&"x.arson-1".parse()?),
                    order_matters: turned.digest() != digest,
                    one_reads_as_a_name: only == fdb("db = \"fdb.arson-1\"")?.digest(),
                    digest: hex(digest),
                    refused: refusals([
                        (
                            named("db = []"),
                            "networks.fdb.names.db: list at least one member",
                        ),
                        (
                            named("db = [\"fdb.arson-1\", \"x.arson-2\", \"fdb.arson-1\"]"),
                            "networks.fdb.names.db: fdb.arson-1 is listed twice",
                        ),
                        (
                            named("db = [\"fdb.arson-1\", \"fdb.arson-4\"]"),
                            "fdb.arson-4 is on arson-4, which the network's hosts do not list",
                        ),
                        (
                            named("db = [\"fdb.arson-1\", \"fdb\"]"),
                            "\"fdb\" is not a member name like fdb.arson-1",
                        ),
                        (named("db = [\"fdb.arson-1\", [\"x.arson-2\"]]"), "names"),
                    ]),
                })
            };
            read().expect("the set-up")
        }
        fn check(
            Parsed {
                balanced,
                single,
                listed,
                order_matters,
                one_reads_as_a_name,
                digest,
                refused,
            }: Parsed,
        ) -> Result<()> {
            let db = ("db".to_string(), "fdb.arson-1, fdb.arson-3".to_string());
            ensure!(balanced == [db], "{balanced:?}");
            ensure!(single == ["one"], "{single:?}");
            ensure!(listed);
            ensure!(!order_matters, "the list's order changed the digest");
            ensure!(!one_reads_as_a_name, "hosts that differ would agree");
            // Pinned: hosts on different versions must agree on it.
            ensure!(
                digest == "e11cf371d7a4a3094b0dfb44db661fbd26630892ef718b4dc265f8e7483eb4d1",
                "{digest}"
            );
            each_says_why(refused)
        }
        check(read())
    }

    // [spec:ars:req:network.aliases/test]
    #[test]
    fn mapped_names_follow_pool_syntax() -> Result<()> {
        fn misjudged() -> Vec<String> {
            let mut rng = Rng::new(59);
            let mut wrong = vec![];
            for _ in 0..1500 {
                let name = rng.string(b"az09-_A.", 34);
                let ok = pool_name_oracle(&name) && name != "localhost";
                if parse(&named(&format!("{name:?} = \"fdb.arson-2\""))).is_ok() != ok {
                    wrong.push(name);
                }
            }
            wrong
        }
        fn check(misjudged: Vec<String>) -> Result<()> {
            ensure!(misjudged.is_empty(), "{misjudged:?}");
            Ok(())
        }
        check(misjudged())
    }

    // [spec:ars:req:network.agreement+1/test]
    // [spec:ars:req:network.aliases/test]
    #[test]
    fn digest_covers_names_in_any_order() -> Result<()> {
        struct Digests {
            unnamed: [String; 2],
            design: [String; 2],
            changed: Vec<String>,
            /// Tables whose digest their order changed.
            ordered: Vec<String>,
            /// Tables whose digest another target did not change.
            blind: Vec<String>,
        }
        fn digests() -> Digests {
            let of = |names: &str| hex(fdb(&named(names)).expect("the names").digest());
            let mut rng = Rng::new(61);
            let targets = ["a.arson-1", "b.arson-2", "c.arson-3", "a.arson-3"];
            let (mut ordered, mut blind) = (vec![], vec![]);
            for _ in 0..300 {
                // Distinct names: the last digit is the entry's index.
                let mut table: Vec<(String, &str)> = (0..rng.below(5))
                    .map(|i| {
                        let name = format!("n{}", rng.below(6) * 10 + i);
                        (name, targets[rng.below(4) as usize])
                    })
                    .collect();
                let text = |t: &[(String, &str)]| {
                    let entries: Vec<String> =
                        t.iter().map(|(n, m)| format!("{n} = {m:?}")).collect();
                    entries.join(", ")
                };
                let digest = of(&text(&table));
                table.reverse();
                if of(&text(&table)) != digest {
                    ordered.push(text(&table));
                }
                if let Some(last) = table.last_mut() {
                    last.1 = targets[usize::from(last.1 == targets[0])];
                    if of(&text(&table)) == digest {
                        blind.push(text(&table));
                    }
                }
            }
            Digests {
                // No names: the digest hosts of an earlier version compute.
                unnamed: [of(""), hex(fdb(&network(DESIGN)).unwrap().digest())],
                design: [
                    of("fdb = \"fdb.arson-1\", fdb3 = \"fdb-3.arson-3\""),
                    of("fdb3 = \"fdb-3.arson-3\", fdb = \"fdb.arson-1\""),
                ],
                changed: [
                    "fdb = \"fdb.arson-1\"",
                    "fdb = \"fdb.arson-1\", fdb3 = \"fdb-3.arson-2\"",
                    "fdb = \"fdb.arson-1\", fdb3 = \"fdb-4.arson-3\"",
                    "fdb = \"fdb.arson-1\", fdb4 = \"fdb-3.arson-3\"",
                    "fdb = \"fdb.arson-1\", fdb3 = \"fdb-3.arson-3\", db = \"fdb.arson-1\"",
                    "fdb = \"fdb-3.arson-3\", fdb3 = \"fdb.arson-1\"",
                ]
                .map(of)
                .into(),
                ordered,
                blind,
            }
        }
        fn check(
            Digests {
                unnamed,
                design,
                changed,
                ordered,
                blind,
            }: Digests,
        ) -> Result<()> {
            ensure!(unnamed[0] == unnamed[1], "{unnamed:?}");
            // Pinned: hosts on different versions must agree on it.
            let pinned = "a7756ab37290dc7aee37e2b82c5a135c705b93f784eef735e686fa81978e32cc";
            ensure!(design == [pinned, pinned], "{design:?}");
            ensure!(ordered.is_empty(), "{ordered:?}");
            ensure!(blind.is_empty(), "{blind:?}");
            let [plain, _] = unnamed;
            let [named, _] = design;
            let mut seen = vec![plain, named];
            for digest in changed {
                ensure!(!seen.contains(&digest), "{digest} twice");
                seen.push(digest);
            }
            Ok(())
        }
        check(digests())
    }

    // [spec:ars:syn:network.definition/test]
    #[test]
    fn digest_ignores_host_order_alone() -> Result<()> {
        struct Digests {
            design: String,
            reordered: String,
            changed: Vec<String>,
        }
        fn digests() -> Digests {
            let of = |fields: &str| hex(fdb(&network(fields)).expect("a network").digest());
            let swap = |from: &str, to: &str| {
                assert!(DESIGN.contains(from), "{from}");
                DESIGN.replace(from, to)
            };
            Digests {
                design: of(DESIGN),
                reordered: of(&swap(
                    "arson-1 = \"10.77.0.0/28\", arson-2 = \"10.77.0.16/28\"",
                    "arson-2 = \"10.77.0.16/28\", arson-1 = \"10.77.0.0/28\"",
                )),
                changed: [
                    swap("10.77.0.0/24", "10.77.0.0/23"),
                    swap("direct", "any"),
                    swap("10.77.0.32/28", "10.77.0.48/28"),
                    swap("10.77.0.32/28", "10.77.0.32/29"),
                    swap(", arson-3 = \"10.77.0.32/28\"", ""),
                    swap("arson-3", "arson-2").replace("arson-2 = \"10.77.0.16/28\", ", ""),
                ]
                .map(|fields| of(&fields))
                .into(),
            }
        }
        fn check(
            Digests {
                design,
                reordered,
                changed,
            }: Digests,
        ) -> Result<()> {
            // Pinned: hosts on different versions must agree on it.
            ensure!(
                design == "66cfdf5e74e8dba9ff30469826542b79d8c5633d65d51b8d463047e3f3588ec7",
                "{design}"
            );
            ensure!(reordered == design, "{reordered}");
            let mut seen = vec![design];
            for digest in changed {
                ensure!(!seen.contains(&digest), "{digest} twice");
                seen.push(digest);
            }
            Ok(())
        }
        check(digests())
    }
}
