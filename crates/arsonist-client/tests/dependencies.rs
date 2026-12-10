//! What arsonist-client links, read from the workspace's Cargo.lock. The
//! lock file lists every target's and every feature's dependencies,
//! development ones included, so a crate missing from it can be in no build
//! of the client.

use std::collections::{BTreeSet, HashMap};

/// Crate-name prefixes the client must never link: arsonist and its host
/// crates, iroh, any TLS library, and HTTP client stacks. The daemon is
/// local, so the client has no use for any of them.
const FORBIDDEN: &[&str] = &[
    "arsonist",
    "arrowslit",
    "crabapple",
    "bao-ssh-agent",
    "iroh",
    "rustls",
    "openssl",
    "native-tls",
    "aws-lc",
    "ring",
    "boring",
    "webpki",
    "schannel",
    "security-framework",
    "ureq",
    "reqwest",
    "hyper",
];

const ALLOWED: &[&str] = &["arsonist-boot", "arsonist-client"];

struct Package {
    name: String,
    version: String,
    workspace: bool,
    dependencies: Vec<String>,
}

fn packages(lock: &str) -> Vec<Package> {
    let mut packages = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block.lines().find_map(|line| {
                let value = line.strip_prefix(key)?.strip_prefix(" = ")?;
                Some(value.trim_matches('"').to_string())
            })
        };
        let dependencies = block
            .split_once("dependencies = [")
            .map(|(_, rest)| rest.split(']').next().unwrap_or(""))
            .unwrap_or("")
            .lines()
            .map(|line| line.trim().trim_end_matches(',').trim_matches('"'))
            .filter(|dep| !dep.is_empty())
            .map(str::to_string)
            .collect();
        packages.push(Package {
            name: field("name").expect("a package has a name"),
            version: field("version").expect("a package has a version"),
            workspace: field("source").is_none(),
            dependencies,
        });
    }
    packages
}

/// `root` and every package it depends on, directly or not.
fn closure<'a>(packages: &'a [Package], root: &str) -> Vec<&'a Package> {
    let mut by_name: HashMap<&str, Vec<&Package>> = HashMap::new();
    for package in packages {
        by_name.entry(&package.name).or_default().push(package);
    }
    let resolve = |dep: &str| -> &'a Package {
        let mut words = dep.split(' ');
        let name = words.next().unwrap_or_default();
        let version = words.next();
        let candidates = &by_name[name];
        match version {
            Some(v) => candidates.iter().find(|p| p.version == v).copied(),
            None => candidates.first().copied(),
        }
        .unwrap_or_else(|| panic!("Cargo.lock names {dep} but has no such package"))
    };
    let mut seen = BTreeSet::new();
    let mut todo = vec![resolve(root)];
    let mut found = Vec::new();
    while let Some(package) = todo.pop() {
        if seen.insert((package.name.as_str(), package.version.as_str())) {
            found.push(package);
            todo.extend(package.dependencies.iter().map(|dep| resolve(dep)));
        }
    }
    found
}

/// What the client links that it must not: a forbidden crate, or a
/// workspace crate other than the boot protocol.
fn violations(lock: &str) -> Vec<String> {
    let packages = packages(lock);
    let mut bad: Vec<String> = closure(&packages, "arsonist-client")
        .into_iter()
        .filter(|p| !ALLOWED.contains(&p.name.as_str()))
        .filter(|p| p.workspace || FORBIDDEN.iter().any(|f| p.name.starts_with(f)))
        .map(|p| p.name.clone())
        .collect();
    bad.sort();
    bad.dedup();
    bad
}

// [spec:ars:def:sandbox.client/test]
#[test]
fn the_client_links_no_part_of_arsonist() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("reading the workspace's Cargo.lock");
    let packages = packages(&lock);
    let names: BTreeSet<&str> = closure(&packages, "arsonist-client")
        .into_iter()
        .map(|p| p.name.as_str())
        .collect();
    assert!(names.contains("arsonist-boot"), "{names:?}");
    assert_eq!(violations(&lock), Vec::<String>::new(), "{names:?}");
}

// [spec:ars:def:sandbox.client/test]
#[test]
fn the_check_catches_arsonist_and_tls() {
    let lock = r#"
[[package]]
name = "arsonist-client"
version = "0.1.0"
dependencies = [
 "arsonist-boot",
 "helper",
]

[[package]]
name = "arsonist-boot"
version = "0.1.0"

[[package]]
name = "helper"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "arsonist",
 "rustls",
]

[[package]]
name = "arsonist"
version = "0.1.0"

[[package]]
name = "rustls"
version = "0.23.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    assert_eq!(violations(lock), ["arsonist", "rustls"]);
}
