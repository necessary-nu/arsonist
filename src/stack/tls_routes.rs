//! The table the publish proxy routes tls publishes by: for each host
//! port, the unit each server name reaches and the port's default. Stack
//! commands write it under the stacks lock whenever they load the stack
//! firewall, from the registrations and the host configuration's grants;
//! the proxy follows the file.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddrV4;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::config::Stacks;
use super::network::UnitRules;
use super::server_name::candidates;

/// The routes file's directory under the stacks directory. It and the file
/// are world-readable, so that the proxy can read them without root: they
/// hold server names and guest addresses, nothing secret.
pub const ROUTES_DIR: &str = "publish";
pub const ROUTES_FILE: &str = "routes.json";

pub fn routes_dir(state_dir: &Path) -> PathBuf {
    super::stacks_dir(state_dir).join(ROUTES_DIR)
}

/// Where a connection goes: a unit's guest address and port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// `stack:unit`, for messages.
    pub unit: String,
    pub address: SocketAddrV4,
}

/// One host port's routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRoutes {
    /// Keyed by server name, exact or `*.` wildcard, in lowercase.
    #[serde(default)]
    pub names: BTreeMap<String, Target>,
    /// For a ClientHello naming no server, or one no name here matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Target>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routes {
    #[serde(default)]
    pub ports: BTreeMap<u16, PortRoutes>,
}

impl Routes {
    /// The unit a ClientHello to host port `port` naming `host_name` goes
    /// to: the exact name, else its wildcard, else the port's default.
    // [spec:ars:req:stack.network.tls.names]
    pub fn route(&self, port: u16, host_name: Option<&[u8]>) -> Option<&Target> {
        let routes = self.ports.get(&port)?;
        let named = host_name
            .map(candidates)
            .unwrap_or_default()
            .into_iter()
            .find_map(|name| routes.names.get(&name));
        named.or(routes.default.as_ref())
    }

    /// Every unit's tls publishes, with the names and defaults their
    /// stacks' grants give them. A unit no ClientHello could reach, as
    /// when its grant has gone or changed since `stack up` checked it, is
    /// named in the warnings returned; two units claiming one name or
    /// one port's default, which only edited registrations can bring
    /// about, are an error.
    // [spec:ars:req:stack.network.tls.names]
    pub fn build(stacks: &Stacks, units: &[UnitRules]) -> Result<(Routes, Vec<String>)> {
        let mut routes = Routes::default();
        let mut warnings = vec![];
        for unit in units.iter().filter(|u| !u.tls.is_empty()) {
            let (stack, service) = unit.name.split_once(':').context("a unit's name")?;
            let grant = stacks.grants.get(stack);
            let names = grant.map(|g| g.names_of(service)).unwrap_or_default();
            let defaults = grant.map(|g| g.tls_defaults()).transpose()?;
            for publish in &unit.tls {
                let target = Target {
                    unit: unit.name.clone(),
                    address: SocketAddrV4::new(unit.guest, publish.port),
                };
                let port = routes.ports.entry(publish.host_port).or_default();
                let is_default = defaults
                    .as_ref()
                    .is_some_and(|d| d.contains(&(publish.host_port, service)));
                if names.is_empty() && !is_default {
                    warnings.push(format!(
                        "{} publishes {} but its grant gives it no server names and does not make it the port's default, so no connection reaches it",
                        unit.name,
                        publish.host()
                    ));
                }
                for name in names {
                    if let Some(other) = port.names.insert(name.to_string(), target.clone()) {
                        bail!(
                            "{}: {name} on port {} is {}'s too",
                            unit.name,
                            publish.host_port,
                            other.unit
                        );
                    }
                }
                if is_default && let Some(other) = port.default.replace(target.clone()) {
                    bail!(
                        "{}: port {} already has {} as its default",
                        unit.name,
                        publish.host_port,
                        other.unit
                    );
                }
            }
        }
        Ok((routes, warnings))
    }

    /// Replaces the routes file whole, world-readable, so that the proxy
    /// reads the old table or the new one, never a mix.
    pub fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        let path = dir.join(ROUTES_FILE);
        let tmp = dir.join(format!("{ROUTES_FILE}.new"));
        let mut open = fs::OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        open.mode(0o644);
        let mut out = open
            .open(&tmp)
            .with_context(|| format!("{}", tmp.display()))?;
        #[cfg(unix)]
        out.set_permissions(fs::Permissions::from_mode(0o644))?;
        out.write_all(&serde_json::to_vec_pretty(self)?)
            .and_then(|()| out.sync_all())
            .with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))
    }

    /// The routes file in `dir`; none at all when it is missing.
    pub fn load(dir: &Path) -> Result<Routes> {
        let path = dir.join(ROUTES_FILE);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("reading {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Routes::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::stack::address::Assignments;
    use crate::stack::file::Stack;
    use crate::stack::network::unit_rules;
    use crate::stack::networks::RemoteMembers;
    use crate::stack::testing::{DIGEST, temp_dir};

    fn host(grants: &str) -> Config {
        let text = format!("[stacks]\nkernel = \"kernel@{DIGEST}\"\n{grants}");
        Config::parse(&text, Path::new("c.toml"), 16).unwrap()
    }

    /// A stack of services, each (name, publish list, the last octet of
    /// its guest address).
    fn stack(name: &str, services: &[(&str, &str, u8)]) -> Stack {
        let mut text = format!("name = \"{name}\"\n");
        for (service, publish, last) in services {
            text += &format!(
                "[services.{service}]\nimage = \"x@{DIGEST}\"\npublish = [{publish}]\naddress = \"172.31.0.{last}\"\n"
            );
        }
        Stack::parse(&text, Path::new("/srv/stack.toml")).unwrap()
    }

    fn build(config: &Config, stacks: &[Stack]) -> Result<(Routes, Vec<String>)> {
        let mut assignments = Assignments::default();
        for s in stacks {
            assignments.register(s, config.stacks()?.subnet)?;
        }
        let units = unit_rules(config, stacks, &assignments, &RemoteMembers::new())?;
        Routes::build(config.stacks()?, &units)
    }

    const CICADA: &str = r#"
[stacks.grants.cicada]
publish = ["80/tcp", "443/tls", "7842/udp"]
server_names = { ui = ["ci.example.com"], relay = ["relay.ci.example.com"] }
tls_default = { 443 = "ui" }
vcpus = 8
memory = "8G"

[stacks.grants.docs]
publish = ["443/tls", "8443/tls"]
server_names = { web = ["*.docs.example.org", "docs.example.org"] }
vcpus = 2
memory = "1G"
"#;

    // [spec:ars:req:stack.network.tls.names/test]
    #[test]
    fn names_and_the_default_pick_the_unit() {
        let config = host(CICADA);
        let cicada = stack(
            "cicada",
            &[
                ("server", "\"80/tcp\"", 2),
                ("ui", "\"443/tls\"", 6),
                ("relay", "\"443:3340/tls\", \"7842/udp\"", 10),
            ],
        );
        let docs = stack(
            "docs",
            &[("web", "\"443:8080/tls\", \"8443:8080/tls\"", 14)],
        );
        let (routes, warnings) = build(&config, &[cicada, docs]).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        let to = |port, name: Option<&str>| {
            routes
                .route(port, name.map(str::as_bytes))
                .map(|t| format!("{} {}", t.unit, t.address))
        };
        let ui = Some("cicada:ui 172.31.0.6:443".to_string());
        let relay = Some("cicada:relay 172.31.0.10:3340".to_string());
        let web = Some("docs:web 172.31.0.14:8080".to_string());
        assert_eq!(to(443, Some("ci.example.com")), ui);
        assert_eq!(to(443, Some("CI.EXAMPLE.COM.")), ui);
        assert_eq!(to(443, Some("relay.ci.example.com")), relay);
        assert_eq!(to(443, Some("Relay.Ci.Example.Com")), relay);
        assert_eq!(to(443, Some("docs.example.org")), web);
        assert_eq!(to(443, Some("api.docs.example.org")), web);
        assert_eq!(to(443, Some("a.b.docs.example.org")), ui, "one label only");
        assert_eq!(to(443, Some("unknown.example.net")), ui, "the default");
        assert_eq!(to(443, Some("192.0.2.1")), ui);
        assert_eq!(to(443, None), ui);
        assert_eq!(to(8443, Some("x.docs.example.org")), web);
        assert_eq!(to(8443, Some("ci.example.com")), None, "no default on 8443");
        assert_eq!(to(8443, None), None);
        assert_eq!(to(80, Some("ci.example.com")), None, "80 is plain tcp");
        assert_eq!(
            routes.ports.keys().copied().collect::<Vec<_>>(),
            [443, 8443]
        );
    }

    // [spec:ars:req:stack.network.tls.names/test]
    #[test]
    fn a_unit_no_hello_reaches_is_named() {
        let config = host(&CICADA.replace("tls_default = { 443 = \"ui\" }\n", ""));
        let cicada = stack(
            "cicada",
            &[("ui", "\"443/tls\"", 2), ("admin", "\"443:9000/tls\"", 6)],
        );
        let (routes, warnings) = build(&config, &[cicada]).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("cicada:admin publishes 443/tls"),
            "{warnings:?}"
        );
        assert_eq!(routes.ports[&443].names.len(), 1);
        assert_eq!(routes.ports[&443].default, None);
        let ungranted = stack("other", &[("ui", "\"443/tls\"", 2)]);
        let (_, warnings) = build(&config, &[ungranted]).unwrap();
        assert!(
            warnings[0].starts_with("other:ui publishes 443/tls"),
            "{warnings:?}"
        );
    }

    // [spec:ars:req:stack.network.tls.names/test]
    #[cfg(unix)]
    #[test]
    fn the_routes_file_round_trips_world_readable() {
        let config = host(CICADA);
        let cicada = stack(
            "cicada",
            &[("ui", "\"443/tls\"", 2), ("relay", "\"443/tls\"", 6)],
        );
        let (routes, _) = build(&config, &[cicada]).unwrap();
        let dir = temp_dir("tls-routes").join(ROUTES_DIR);
        assert_eq!(Routes::load(&dir).unwrap(), Routes::default());
        routes.save(&dir).unwrap();
        assert_eq!(Routes::load(&dir).unwrap(), routes);
        #[cfg(unix)]
        for (path, mode) in [(dir.clone(), 0o755), (dir.join(ROUTES_FILE), 0o644)] {
            let found = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(found, mode, "{}", path.display());
        }
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }
}
