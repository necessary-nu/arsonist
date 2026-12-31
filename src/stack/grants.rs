//! Holding a stack file to what the host grants its stack.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::file::{NetworkMode, Stack};
use super::port::Publish;
use crate::config::{StackGrant, Stacks};

/// Refuses a stack the host has not granted, or one that asks for more than
/// its grant: unpublished host ports, egress, vCPUs, memory, volume space,
/// or host paths outside the granted ones.
// [spec:ars:req:stack.grants]
// [spec:ars:syn:stack.deploy]
pub fn check_grant(stack: &Stack, stacks: &Stacks) -> Result<()> {
    let name = &stack.name;
    let grant = stacks.grant(name)?;
    let mut vcpus = 0u64;
    let mut memory = 0u64;
    // A volume two units name is one volume, created at the larger size.
    let mut volumes: BTreeMap<&str, u64> = BTreeMap::new();
    for (unit_name, kind, unit) in stack.units() {
        let field = format!("{}.{unit_name}", kind.table());
        if let Some(publish) = unit
            .publish()
            .iter()
            .find(|p| !grant.publish.contains(&p.host()))
        {
            bail!(
                "{field}.publish: host port {} is not in [stacks.grants.{name}] publish",
                publish.host()
            );
        }
        reachable_by_name(grant, name, unit_name, unit.publish())
            .with_context(|| format!("{field}.publish"))?;
        if unit.network == NetworkMode::Egress && !grant.egress {
            bail!("{field}.network: [stacks.grants.{name}] does not grant egress");
        }
        for (what, path) in unit.host_paths() {
            granted_path(grant, path)
                .with_context(|| format!("{field}.{what}: not granted to stack {name}"))?;
        }
        vcpus += u64::from(unit.vcpus);
        memory = memory.saturating_add(unit.memory.0);
        for volume in &unit.volumes {
            let size = volumes.entry(&volume.name).or_default();
            *size = (*size).max(volume.size.0);
        }
    }
    if vcpus > u64::from(grant.vcpus) {
        bail!(
            "stack {name} asks for {vcpus} vCPUs, more than the {} its grant allows",
            grant.vcpus
        );
    }
    if memory > grant.memory.0 {
        bail!(
            "stack {name} asks for {} MiB of memory, more than the {} MiB its grant allows",
            memory >> 20,
            grant.memory.0 >> 20
        );
    }
    let volume_bytes = volumes.values().fold(0u64, |a, b| a.saturating_add(*b));
    let granted = grant.volumes.map_or(0, |s| s.0);
    if volume_bytes > granted {
        bail!(
            "stack {name} asks for {} MiB of volumes, more than the {} MiB its grant allows",
            volume_bytes >> 20,
            granted >> 20
        );
    }
    Ok(())
}

/// Refuses a service's tls publish that no ClientHello could reach: one
/// whose service the grant gives no server names and that is not its
/// port's default.
// [spec:ars:req:stack.network.tls.names]
fn reachable_by_name(
    grant: &StackGrant,
    stack: &str,
    service: &str,
    publish: &[Publish],
) -> Result<()> {
    if !grant.names_of(service).is_empty() {
        return Ok(());
    }
    let defaults = grant.tls_defaults()?;
    for p in publish.iter().filter(|p| p.is_tls()) {
        if !defaults.contains(&(p.host_port, service)) {
            bail!(
                "{} reaches {service} by server name, but [stacks.grants.{stack}] gives it no server_names and tls_default does not name it for port {}",
                p.host(),
                p.host_port
            );
        }
    }
    Ok(())
}

/// Resolves `path`, following symbolic links, and returns where it leads if
/// that is inside one of the grant's paths. Preparation calls it again for
/// each file at boot and reads the returned path. A component replaced by a
/// symbolic link between the check and the read still redirects the read,
/// so granted paths must not be writable by anyone the host does not trust.
// [spec:ars:req:stack.grants]
pub fn granted_path(grant: &StackGrant, path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("{} is not absolute", path.display());
    }
    let resolved =
        fs::canonicalize(path).with_context(|| format!("{} does not resolve", path.display()))?;
    // Granted paths resolve too, so a granted symbolic link grants its target.
    let inside = grant
        .paths
        .iter()
        .filter_map(|granted| fs::canonicalize(granted).ok())
        .any(|granted| resolved.starts_with(granted));
    if !inside {
        let granted: Vec<_> = grant
            .paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        bail!(
            "{} resolves to {}, outside the granted paths [{}]",
            path.display(),
            resolved.display(),
            granted.join(", ")
        );
    }
    Ok(resolved)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::config::Config;
    use crate::stack::testing::{DIGEST, Rng, cicada, temp_dir};

    fn host(grants: &str) -> Stacks {
        let text = format!("[stacks]\nkernel = \"kernel@{DIGEST}\"\n{grants}");
        Config::parse(&text, Path::new("c.toml"), 16)
            .unwrap()
            .stacks
            .unwrap()
    }

    fn grant_of(paths: &[&Path]) -> StackGrant {
        let paths: Vec<String> = paths
            .iter()
            .map(|p| format!("{:?}", p.display().to_string()))
            .collect();
        host(&format!(
            "[stacks.grants.s]\nvcpus = 2\nmemory = \"1G\"\npaths = [{}]\n",
            paths.join(", ")
        ))
        .grants["s"]
            .clone()
    }

    fn stack(dir: &Path, fields: &str) -> Stack {
        let text = format!("name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\n{fields}\n");
        Stack::parse(&text, &dir.join("stack.toml")).unwrap()
    }

    fn refusal(stack: &Stack, stacks: &Stacks) -> String {
        format!("{:#}", check_grant(stack, stacks).unwrap_err())
    }

    // [spec:ars:req:stack.grants/test]
    #[test]
    fn host_paths_must_resolve_inside_a_granted_path() {
        let root = temp_dir("grant-paths");
        let granted = root.join("granted");
        fs::create_dir_all(granted.join("sub")).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        fs::create_dir_all(root.join("granted-evil")).unwrap();
        for f in [
            "granted/secret",
            "granted/sub/f",
            "outside/secret",
            "granted-evil/f",
        ] {
            fs::write(root.join(f), "x").unwrap();
        }
        symlink("../outside/secret", granted.join("escape")).unwrap();
        symlink("../outside", granted.join("escape-dir")).unwrap();
        symlink("granted/secret", root.join("link-in")).unwrap();
        symlink("granted", root.join("granted-link")).unwrap();
        let grant = grant_of(&[&granted]);
        let canonical = fs::canonicalize(&granted).unwrap();

        let allowed = [
            (granted.join("secret"), canonical.join("secret")),
            (granted.join("sub"), canonical.join("sub")),
            (granted.join("sub/../secret"), canonical.join("secret")),
            (granted.clone(), canonical.clone()),
            (root.join("link-in"), canonical.join("secret")),
        ];
        for (path, resolved) in allowed {
            assert_eq!(
                granted_path(&grant, &path).unwrap(),
                resolved,
                "{}",
                path.display()
            );
        }
        let refused = [
            (granted.join("escape"), "outside the granted paths"),
            (
                granted.join("escape-dir/secret"),
                "outside the granted paths",
            ),
            (
                granted.join("../outside/secret"),
                "outside the granted paths",
            ),
            (root.join("granted-evil/f"), "outside the granted paths"),
            (root.join("outside/secret"), "outside the granted paths"),
            (granted.join("missing"), "does not resolve"),
            (PathBuf::from("granted/secret"), "not absolute"),
        ];
        for (path, expected) in refused {
            let e = format!("{:#}", granted_path(&grant, &path).unwrap_err());
            assert!(e.contains(expected), "{}: {e}", path.display());
        }

        // A granted symbolic link grants what it points to.
        let via_link = grant_of(&[&root.join("granted-link")]);
        assert!(granted_path(&via_link, &granted.join("secret")).is_ok());
        assert!(
            granted_path(&grant_of(&[&root.join("missing")]), &granted.join("secret")).is_err()
        );
        assert!(granted_path(&grant_of(&[]), &granted.join("secret")).is_err());

        // A file swapped for a link after stack up is refused at boot.
        let file = granted.join("rotated");
        fs::write(&file, "x").unwrap();
        assert!(granted_path(&grant, &file).is_ok());
        fs::remove_file(&file).unwrap();
        symlink(root.join("outside/secret"), &file).unwrap();
        assert!(granted_path(&grant, &file).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    // [spec:ars:req:stack.grants/test]
    #[test]
    fn a_stack_without_a_grant_is_refused() {
        let s = stack(Path::new("/srv"), "");
        assert!(refusal(&s, &host("")).contains("no [stacks.grants.s]"));
        let other = host("[stacks.grants.t]\nvcpus = 2\nmemory = \"1G\"\n");
        assert!(refusal(&s, &other).contains("no [stacks.grants.s]"));
        assert!(check_grant(&s, &host("[stacks.grants.s]\nvcpus = 2\nmemory = \"1G\"\n")).is_ok());
    }

    // [spec:ars:req:stack.grants/test]
    #[test]
    fn publish_egress_and_paths_stay_within_the_grant() {
        let root = temp_dir("grant-stack");
        fs::create_dir_all(root.join("conf")).unwrap();
        fs::write(root.join("conf/app.toml"), "x").unwrap();
        fs::write(root.join("token"), "x").unwrap();
        let stacks = host(&format!(
            "[stacks.grants.s]\npublish = [\"443/tcp\", \"53/udp\"]\npaths = [{:?}]\nvcpus = 8\nmemory = \"8G\"\n",
            root.join("conf").display().to_string()
        ));
        let cases = [
            ("publish = [\"443/tcp\"]", None),
            ("publish = [\"443:8443/tcp\", \"53/udp\"]", None),
            (
                "publish = [\"8443:443/tcp\"]",
                Some("host port 8443/tcp is not in [stacks.grants.s] publish"),
            ),
            ("publish = [\"443/udp\"]", Some("host port 443/udp")),
            ("network = \"egress\"", Some("does not grant egress")),
            ("network = \"none\"", None),
            (
                "files = [{ host = \"conf/app.toml\", guest = \"/etc/app.toml\" }]",
                None,
            ),
            ("files = [{ host = \"conf\", guest = \"/etc/app\" }]", None),
            (
                "files = [{ host = \"token\", guest = \"/t\" }]",
                Some("services.a.files[0].host: not granted"),
            ),
            ("env_files = { TOKEN = \"conf/app.toml\" }", None),
            (
                "env_files = { TOKEN = \"token\" }",
                Some("services.a.env_files.TOKEN: not granted"),
            ),
            (
                "env_files = { TOKEN = \"conf/missing\" }",
                Some("does not resolve"),
            ),
        ];
        for (fields, expected) in cases {
            let result = check_grant(&stack(&root, fields), &stacks);
            match expected {
                None => assert!(result.is_ok(), "{fields}: {result:?}"),
                Some(text) => {
                    let e = format!("{:#}", result.unwrap_err());
                    assert!(e.contains(text), "{fields}: {e}");
                }
            }
        }
        let egress = host("[stacks.grants.s]\negress = true\nvcpus = 2\nmemory = \"1G\"\n");
        assert!(check_grant(&stack(&root, "network = \"egress\""), &egress).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }

    // [spec:ars:req:stack.network.tls.names/test]
    #[test]
    fn a_tls_publish_needs_names_or_the_default() {
        let stacks = host(
            "[stacks.grants.s]\nvcpus = 8\nmemory = \"8G\"\npublish = [\"443/tls\", \"8443/tls\", \"80/tcp\"]\nserver_names = { named = [\"ci.example.com\"] }\ntls_default = { 443 = \"fallback\" }\n",
        );
        let two = |service: &str, publish: &str| {
            let text = format!(
                "name = \"s\"\n[services.{service}]\nimage = \"x@{DIGEST}\"\npublish = [{publish}]\n"
            );
            Stack::parse(&text, Path::new("/srv/stack.toml")).unwrap()
        };
        let cases = [
            ("named", "\"443/tls\", \"8443/tls\"", None),
            ("fallback", "\"443:9000/tls\"", None),
            ("plain", "\"80/tcp\"", None),
            (
                "fallback",
                "\"443/tls\", \"8443/tls\"",
                Some(
                    "services.fallback.publish: 8443/tls reaches fallback by server name, but [stacks.grants.s] gives it no server_names and tls_default does not name it for port 8443",
                ),
            ),
            (
                "nameless",
                "\"443/tls\"",
                Some("services.nameless.publish: 443/tls reaches nameless"),
            ),
            (
                "named",
                "\"443/tcp\"",
                Some("host port 443/tcp is not in [stacks.grants.s] publish"),
            ),
            (
                "named",
                "\"9443/tls\"",
                Some("host port 9443/tls is not in"),
            ),
        ];
        for (service, publish, expected) in cases {
            let result = check_grant(&two(service, publish), &stacks);
            match expected {
                None => assert!(result.is_ok(), "{service} {publish}: {result:?}"),
                Some(text) => {
                    let e = format!("{:#}", result.unwrap_err());
                    assert!(e.contains(text), "{service} {publish}: {e}");
                }
            }
        }
    }

    // [spec:ars:req:stack.grants/test]
    #[test]
    fn the_units_together_stay_within_the_grants_totals() {
        let mut rng = Rng::new(17);
        for _ in 0..200 {
            let units = 1 + rng.below(5);
            let mut text = String::from("name = \"s\"\n");
            let (mut vcpus, mut mib, mut volume_gib) = (0u64, 0u64, 0u64);
            let mut shared_gib = 0;
            for i in 0..units {
                let v = [1, 2, 4, 6][rng.below(4) as usize];
                let m = 128 * (1 + rng.below(16));
                let g = 1 + rng.below(20);
                let table = if rng.chance(30) { "jobs" } else { "services" };
                text += &format!(
                    "[{table}.u{i}]\nimage = \"x@{DIGEST}\"\nvcpus = {v}\nmemory = \"{m}M\"\nvolumes = [{{ name = \"own{i}\", guest = \"/o\", size = \"{g}G\" }}"
                );
                // A volume several units name counts once, at its largest size.
                if rng.chance(50) {
                    let s = 1 + rng.below(9);
                    shared_gib = shared_gib.max(s);
                    text += &format!(", {{ name = \"shared\", guest = \"/s\", size = \"{s}G\" }}");
                }
                text += "]\n";
                vcpus += v;
                mib += m;
                volume_gib += g;
            }
            volume_gib += shared_gib;
            let s = Stack::parse(&text, Path::new("/srv/stack.toml")).unwrap();
            let grant = |v: u64, m: u64, g: u64| {
                host(&format!(
                    "[stacks.grants.s]\nvcpus = {v}\nmemory = \"{m}M\"\nvolumes = \"{g}G\"\n"
                ))
            };
            assert!(
                check_grant(&s, &grant(vcpus, mib, volume_gib)).is_ok(),
                "{text}"
            );
            let e = refusal(&s, &grant(vcpus - 1, mib, volume_gib));
            assert!(e.contains(&format!("asks for {vcpus} vCPUs")), "{e}");
            let e = refusal(&s, &grant(vcpus, mib - 1, volume_gib));
            assert!(e.contains(&format!("asks for {mib} MiB of memory")), "{e}");
            let e = refusal(&s, &grant(vcpus, mib, volume_gib - 1));
            assert!(
                e.contains(&format!("asks for {} MiB of volumes", volume_gib << 10)),
                "{e}"
            );
        }
        let no_volumes = host("[stacks.grants.s]\nvcpus = 2\nmemory = \"1G\"\n");
        let with_volume = stack(
            Path::new("/srv"),
            "volumes = [{ name = \"v\", guest = \"/v\" }]",
        );
        assert!(refusal(&with_volume, &no_volumes).contains("1024 MiB of volumes"));
    }

    // [spec:ars:req:stack.grants/test]
    #[test]
    fn the_design_grant_admits_the_design_stack() {
        let root = temp_dir("grant-design");
        fs::write(root.join("garage.toml"), "x").unwrap();
        fs::create_dir_all(root.join("secrets")).unwrap();
        fs::write(root.join("secrets/rpc_secret"), "x").unwrap();
        fs::write(root.join("admin_token"), "x").unwrap();
        let text = cicada().replace(
            "/etc/cicada/secrets/admin_token",
            &root.join("admin_token").display().to_string(),
        );
        let s = Stack::parse(&text, &root.join("stack.toml")).unwrap();
        let grants = format!(
            "[stacks.grants.cicada]\npublish = [\"80/tcp\", \"443/tcp\", \"8433/tcp\", \"4433/udp\", \"4434/udp\"]\npaths = [{:?}]\negress = true\nvcpus = 12\nmemory = \"16G\"\nvolumes = \"400G\"\n",
            root.display().to_string()
        );
        check_grant(&s, &host(&grants)).unwrap();
        assert!(check_grant(&s, &host(&grants.replace("vcpus = 12", "vcpus = 11"))).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
