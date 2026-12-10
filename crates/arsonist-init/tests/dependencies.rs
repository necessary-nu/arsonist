//! What arsonist-init links, read from the workspace's Cargo.lock. The lock
//! file lists every target's and every feature's dependencies, development
//! ones included, so a crate missing from it can be in no build of init.

use std::collections::{BTreeSet, HashMap};

/// Crate-name prefixes init must never link: arsonist itself, iroh, any
/// TLS library, and the HTTP clients the registry client is built on.
const FORBIDDEN: &[&str] = &[
    "arsonist",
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

fn init_closure(lock: &str) -> Vec<String> {
    let packages = packages(lock);
    let found = closure(&packages, "arsonist-init");
    let mut names: Vec<String> = found.iter().map(|p| p.name.clone()).collect();
    names.sort();
    names.dedup();
    names
}

fn forbidden(names: &[String]) -> Vec<&String> {
    names
        .iter()
        .filter(|name| {
            name.as_str() != "arsonist-boot"
                && name.as_str() != "arsonist-init"
                && FORBIDDEN.iter().any(|f| name.starts_with(f))
        })
        .collect()
}

// [spec:ars:req:runtime.boot.init-scope/test]
#[test]
fn init_links_no_host_only_crate() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("reading the workspace's Cargo.lock");
    let names = init_closure(&lock);
    assert!(names.contains(&"arsonist-boot".to_string()), "{names:?}");
    assert_eq!(
        forbidden(&names),
        Vec::<&String>::new(),
        "init links {names:?}"
    );

    let packages = packages(&lock);
    let workspace: BTreeSet<&str> = closure(&packages, "arsonist-init")
        .into_iter()
        .filter(|p| p.workspace)
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        workspace,
        BTreeSet::from(["arsonist-boot", "arsonist-init"]),
        "init shares only the boot protocol with the rest of the workspace"
    );
}

// [spec:ars:req:runtime.boot.init-scope/test]
#[test]
fn the_check_catches_a_host_dependency() {
    let lock = r#"
[[package]]
name = "arsonist-init"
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
 "rustls 0.23.1",
]

[[package]]
name = "rustls"
version = "0.21.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "rustls"
version = "0.23.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "aws-lc-rs",
]

[[package]]
name = "aws-lc-rs"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let names = init_closure(lock);
    assert_eq!(
        forbidden(&names),
        [&"aws-lc-rs".to_string(), &"rustls".to_string()]
    );
}
