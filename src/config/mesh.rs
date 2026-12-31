//! What a host configuration's `[mesh]` and `[networks.<name>]` tables say
//! of this host.

use std::collections::BTreeMap;

use arsonist_base::net::Subnet;

use super::Config;

impl Config {
    /// Every network's subnet, whether or not the network lists this host:
    /// what slots and sandbox runs must never reach.
    // [spec:ars:req:network.isolation]
    pub fn network_subnets(&self) -> Vec<Subnet> {
        self.networks.values().map(|n| n.subnet).collect()
    }

    /// This host's block in each network that lists it, by network.
    // [spec:ars:syn:network.definition]
    pub fn network_blocks(&self) -> BTreeMap<String, Subnet> {
        let Some(mesh) = &self.mesh else {
            return BTreeMap::new();
        };
        self.networks
            .iter()
            .filter_map(|(name, network)| Some((name.clone(), network.block(&mesh.name)?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use anyhow::Result;
    use arsonist_base::testing::DIGEST;

    use super::*;
    use crate::config::{EndpointId, Transport};

    const ARSON_2: &str = "b21a4c9e0f6d3a7b8c1e2d4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d69d";
    const ARSON_3: &str = "c4e1d2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90a1b202";

    fn parse(text: &str) -> Result<Config> {
        Config::parse(text, Path::new("c.toml"), 16)
    }

    fn err(text: &str) -> String {
        format!("{:#}", parse(text).expect_err(text))
    }

    /// A stacks host named arson-1 that knows arson-2 and arson-3, then
    /// `rest`, which starts with a table header.
    fn host(rest: &str) -> String {
        format!(
            "[stacks]\nkernel = \"k@{DIGEST}\"\n[mesh]\nname = \"arson-1\"\n[mesh.hosts]\narson-2 = \"{ARSON_2}\"\narson-3 = \"{ARSON_3}\"\n{rest}"
        )
    }

    fn network(fields: &str) -> String {
        host(&format!("[networks.fdb]\n{fields}\n"))
    }

    const DESIGN: &str = "subnet = \"10.77.0.0/24\"\ntransport = \"direct\"\nhosts = { arson-1 = \"10.77.0.0/28\", arson-2 = \"10.77.0.16/28\", arson-3 = \"10.77.0.32/28\" }";

    // [spec:ars:def:mesh.name/test]
    // [spec:ars:syn:network.definition/test]
    #[test]
    fn the_design_mesh_and_network_parse() {
        let relays =
            "relays = [\"https://relay.example.org\"]\nrelay_ca = \"/etc/arsonist/relay-ca.pem\"\n";
        let c = parse(&network(DESIGN).replace("[mesh.hosts]", &format!("{relays}[mesh.hosts]")))
            .unwrap();
        let mesh = c.mesh.as_ref().unwrap();
        assert_eq!(mesh.name, "arson-1");
        assert_eq!(mesh.key_file, Path::new("/etc/arsonist/mesh.key"));
        assert_eq!(mesh.port, 7843);
        assert_eq!(mesh.relays[0].as_str(), "https://relay.example.org");
        assert_eq!(
            mesh.relay_ca.as_deref(),
            Some(Path::new("/etc/arsonist/relay-ca.pem"))
        );
        assert!(mesh.addresses.is_empty());
        assert_eq!(mesh.hosts["arson-2"].to_string(), ARSON_2);
        assert_eq!(mesh.hosts["arson-3"].as_bytes()[..2], [0xc4, 0xe1]);
        let id: EndpointId = ARSON_3.parse().unwrap();
        assert_eq!(mesh.host_named(&id), Some("arson-3"));
        assert!(mesh.knows("arson-1") && mesh.knows("arson-2") && !mesh.knows("arson-4"));

        let fdb = &c.networks["fdb"];
        assert_eq!(fdb.subnet.to_string(), "10.77.0.0/24");
        assert_eq!(fdb.transport, Transport::Direct);
        assert_eq!(fdb.block("arson-2").unwrap().to_string(), "10.77.0.16/28");
        assert_eq!(fdb.owner(Ipv4Addr::new(10, 77, 0, 33)), Some("arson-3"));
        assert_eq!(fdb.owner(Ipv4Addr::new(10, 77, 0, 48)), None);
        let blocks = c.network_blocks();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks["fdb"].to_string(), "10.77.0.0/28");

        let set = "key_file = \"/srv/mesh.key\"\nport = 9000\n[mesh.hosts]";
        let c = parse(&host("").replace("[mesh.hosts]", set)).unwrap();
        let mesh = c.mesh.unwrap();
        assert_eq!(
            (mesh.key_file.to_str(), mesh.port),
            (Some("/srv/mesh.key"), 9000)
        );
        assert!(mesh.relays.is_empty() && c.networks.is_empty());
        let any = network(&DESIGN.replace("direct", "any"));
        assert_eq!(
            parse(&any).unwrap().networks["fdb"].transport,
            Transport::Any
        );
        assert!(
            parse(&format!("[stacks]\nkernel = \"k@{DIGEST}\"\n"))
                .unwrap()
                .mesh
                .is_none()
        );
    }

    // [spec:ars:def:mesh.name/test]
    // [spec:ars:syn:network.definition/test]
    // [spec:ars:req:network.aliases/test]
    #[test]
    fn the_example_mesh_section_parses_uncommented() {
        let example = include_str!("../../config.example.toml");
        let section: String = example
            .lines()
            .skip_while(|l| *l != "# [mesh]")
            .take_while(|l| l.starts_with("# [") || l.starts_with("# ") && l.contains(" = "))
            .map(|l| format!("{}\n", &l[2..]))
            .collect();
        let c = parse(&format!("[stacks]\nkernel = \"k@{DIGEST}\"\n{section}")).unwrap();
        assert_eq!(c.mesh.unwrap().relays.len(), 1);
        assert_eq!(c.networks["fdb"].hosts.len(), 2);
        assert_eq!(c.networks["fdb"].names["fdb"].to_string(), "fdb.arson-1");
    }

    // [spec:ars:syn:network.definition/test]
    #[test]
    fn network_tables_that_cannot_work_are_refused() {
        let cases = [
            (
                network(&DESIGN.replace("10.77.0.", "172.30.0.")),
                "networks.fdb.subnet: 172.30.0.0/24 overlaps network.subnet 172.30.0.0/16",
            ),
            (
                network(&DESIGN.replace("10.77.0.", "172.31.0.")),
                "overlaps stacks.subnet 172.31.0.0/24",
            ),
            (
                format!("[stacks]\nkernel = \"k@{DIGEST}\"\n[networks.fdb]\n{DESIGN}\n"),
                "networks.fdb: networks need [mesh]",
            ),
            (
                host("[stacks.grants.s]\nvcpus = 2\nmemory = \"1G\"\nnetworks = [\"fdb\"]\n"),
                "stacks.grants.s.networks: the host has no [networks.fdb]",
            ),
        ];
        for (text, expected) in cases {
            let e = err(&text);
            assert!(e.contains(expected), "{expected}: {e}");
        }
        let elsewhere = format!(
            "{}[networks.other]\nsubnet = \"10.78.0.0/16\"\ntransport = \"any\"\nhosts = {{ arson-2 = \"10.78.0.0/16\" }}\n[stacks.grants.s]\nvcpus = 2\nmemory = \"1G\"\nnetworks = [\"fdb\", \"other\"]\n",
            network(DESIGN)
        );
        let c = parse(&elsewhere).unwrap();
        assert_eq!(c.stacks().unwrap().grants["s"].networks, ["fdb", "other"]);
        assert_eq!(c.network_blocks().keys().collect::<Vec<_>>(), ["fdb"]);
    }
}
