//! The links gate: a unit that joins networks boots only once every link
//! target of each resolves, a target on this host to the address its
//! member holds and one on another host to the address the directory gave.

use anyhow::Result;

use crate::config::Config;
use crate::stack::member_guest::{WaitingLink, waiting_links};
use crate::stack::networks::{RemoteMembers, remote_members};
use crate::stack::{Assignments, Stack, StacksLock};

/// What the gate read under the stacks lock.
#[derive(Debug, Default)]
pub(super) struct Links {
    /// The directory, from which the boot resolves other hosts' targets,
    /// so that it uses the entries the gate checked.
    pub remote: RemoteMembers,
    pub waiting: Vec<WaitingLink>,
}

/// Reads the assignments and the directory only for a unit with a link on
/// some network.
// [spec:ars:req:network.guest+1]
pub(super) fn check(
    config: &Config,
    lock: &StacksLock,
    stack: &Stack,
    unit: &str,
) -> Result<Links> {
    let links = stack
        .memberships()
        .any(|j| j.unit == unit && !j.membership.links.is_empty());
    if !links {
        return Ok(Links::default());
    }
    let assignments = Assignments::load(lock)?;
    let remote = remote_members(lock)?;
    let waiting = waiting_links(config, &assignments, &remote, stack, unit);
    Ok(Links { remote, waiting })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::stack::networks::DIRECTORY_FILE;
    use crate::stack::testing::{DIGEST, network_host, temp_dir};

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn the_gate_reads_assignments_and_the_directory() {
        let state = temp_dir("links-gate");
        let config = network_host("");
        let stack = Stack::parse(
            &format!(
                "name = \"app\"\n\
                 [services.client]\nimage = \"x@{DIGEST}\"\n\
                 networks.fdb = {{ links = {{ \"fdb.arson-1\" = [\"4500/tcp\"], \"fdb-3.arson-3\" = [\"4500/tcp\"] }} }}\n\
                 [services.fdb]\nimage = \"x@{DIGEST}\"\nnetworks.fdb = {{ serve = [\"4500/tcp\"] }}\n\
                 [services.plain]\nimage = \"x@{DIGEST}\"\n"
            ),
            Path::new("/srv/app/stack.toml"),
        )
        .unwrap();
        let lock = StacksLock::acquire(&state).unwrap();
        let waiting = |unit: &str| -> Vec<String> {
            let links = check(&config, &lock, &stack, unit).unwrap();
            links.waiting.iter().map(|w| w.to_string()).collect()
        };
        assert_eq!(
            waiting("client"),
            ["fdb-3.arson-3 on network fdb", "fdb.arson-1 on network fdb"],
            "nothing is registered yet"
        );

        let mut assignments = Assignments::default();
        assignments
            .register(&stack, config.stacks().unwrap().subnet)
            .unwrap();
        assignments
            .register_members(&stack, &config.network_blocks())
            .unwrap();
        assignments.save(&lock).unwrap();
        assert_eq!(waiting("client"), ["fdb-3.arson-3 on network fdb"]);

        fs::write(
            lock.dir().join(DIRECTORY_FILE),
            r#"{"fdb":{"fdb-3.arson-3":"10.77.0.33"}}"#,
        )
        .unwrap();
        let links = check(&config, &lock, &stack, "client").unwrap();
        assert_eq!(links.waiting, []);
        assert_eq!(links.remote["fdb"].len(), 1, "the boot resolves from it");

        fs::write(lock.dir().join(DIRECTORY_FILE), "{").unwrap();
        assert!(
            check(&config, &lock, &stack, "fdb").is_ok(),
            "no links: no read"
        );
        assert!(check(&config, &lock, &stack, "plain").is_ok());
        assert!(check(&config, &lock, &stack, "client").is_err());
        drop(lock);
        fs::remove_dir_all(&state).unwrap();
    }
}
