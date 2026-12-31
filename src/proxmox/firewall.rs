//! Verification and enforcement of nftables coexistence alongside Proxmox VE's
//! `pve-firewall` and `proxmox-firewall`, ensuring Arsonist operates strictly
//! inside its own named tables without flushing or shadowing `vmbr*`/SDN traffic.

/// The exact nftables `(family, table)` pairs owned by Arsonist.
// [spec:ars:req:proxmox.firewall.coexistence]
pub const ARSONIST_NFT_TABLES: &[(&str, &str)] = &[
    ("ip", crate::net::NFT_TABLE),
    ("ip6", crate::net::NFT_TABLE),
    ("ip", crate::stack::network::TABLE),
    ("ip6", crate::stack::network::TABLE),
];

/// Returns true when Proxmox VE's firewall (`proxmox-firewall` nftables table
/// or `pve-firewall`/`proxmox-firewall` systemd units) is active on the host.
// [spec:ars:req:proxmox.firewall.coexistence]
pub fn detect_proxmox_firewall(nft_tables_output: &str, active_units: &[&str]) -> bool {
    let has_table = nft_tables_output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("proxmox-firewall")
            || lower.contains("proxmox_firewall")
            || lower.contains("pve-firewall")
    });
    let has_unit = active_units
        .iter()
        .any(|u| *u == "pve-firewall.service" || *u == "proxmox-firewall.service");
    has_table || has_unit
}

/// Returns the exact `nft` teardown commands that remove only Arsonist's tables
/// without touching Proxmox firewall tables or flushing the host ruleset.
// [spec:ars:req:proxmox.firewall.coexistence]
pub fn teardown_commands() -> Vec<[&'static str; 4]> {
    ARSONIST_NFT_TABLES
        .iter()
        .map(|&(family, table)| ["delete", "table", family, table])
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use anyhow::Result;

    use super::*;
    use crate::config::Config;
    use crate::net::{Subnet, nft_ipv6_ruleset, nft_ruleset, verify_nft_coexistence};
    use crate::stack::address::Assignments;
    use crate::stack::file::Stack;
    use crate::stack::network::{stack_ipv6_ruleset, stack_ruleset, unit_rules};
    use crate::stack::networks::RemoteMembers;
    use crate::stack::testing::DIGEST;

    // [spec:ars:req:proxmox.firewall.coexistence/test]
    #[test]
    fn proxmox_firewall_isolates_tables_and_vmbr_traffic() -> Result<(), String> {
        struct Facts {
            slot_v4_ok: bool,
            slot_v6_ok: bool,
            stack_v4_ok: bool,
            stack_v6_ok: bool,
            flush_rejected: bool,
            policy_drop_rejected: bool,
            foreign_table_rejected: bool,
            unscoped_drop_rejected: bool,
            pve_detected: bool,
            teardown_tables: Vec<(String, String)>,
        }
        fn produce() -> Facts {
            let slot_subnet: Subnet = "172.30.0.0/16".parse().unwrap();
            let slot_v4 = nft_ruleset(slot_subnet, "vmbr0", &[], &[]);
            let slot_v6 = nft_ipv6_ruleset();

            let cfg_text = format!(
                r#"
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[stacks.grants.app]
vcpus = 2
memory = "1G"
egress = true
publish = ["8080/tcp"]
"#
            );
            let cfg = Config::parse(&cfg_text, Path::new("c.toml"), 4).unwrap();
            let app = Stack::parse(
                &format!(
                    r#"
name = "app"
[services.web]
image = "ghcr.io/example/web@{DIGEST}"
network = "egress"
publish = ["8080/tcp"]
"#
                ),
                Path::new("/srv/app/stack.toml"),
            )
            .unwrap();
            let mut assignments = Assignments::default();
            assignments
                .register(&app, cfg.stacks().unwrap().subnet)
                .unwrap();
            let units = unit_rules(&cfg, &[app], &assignments, &RemoteMembers::new()).unwrap();
            let stack_v4 = stack_ruleset(
                cfg.stacks().unwrap().subnet,
                "vmbr0",
                &[],
                &[],
                &units,
                None,
            );
            let stack_v6 = stack_ipv6_ruleset();

            let slot_v4_ok = verify_nft_coexistence(&slot_v4, "ip", "arsonist").is_ok();
            let slot_v6_ok = verify_nft_coexistence(&slot_v6, "ip6", "arsonist").is_ok();
            let stack_v4_ok = verify_nft_coexistence(&stack_v4, "ip", "arsonist_stacks").is_ok();
            let stack_v6_ok = verify_nft_coexistence(&stack_v6, "ip6", "arsonist_stacks").is_ok();

            let flush_rejected =
                verify_nft_coexistence("flush ruleset\ntable ip arsonist {\n}\n", "ip", "arsonist")
                    .is_err();
            let policy_drop_rejected = verify_nft_coexistence(
                "table ip arsonist {\n  chain forward {\n    type filter hook forward priority filter; policy drop;\n  }\n}\n",
                "ip",
                "arsonist",
            )
            .is_err();
            let foreign_table_rejected = verify_nft_coexistence(
                "delete table inet proxmox-firewall\ntable ip arsonist {\n}\n",
                "ip",
                "arsonist",
            )
            .is_err();
            let unscoped_drop_rejected = verify_nft_coexistence(
                "table ip arsonist {\n  chain forward {\n    type filter hook forward priority filter; policy accept;\n    iifname \"vmbr0\" drop\n  }\n}\n",
                "ip",
                "arsonist",
            )
            .is_err();

            let pve_detected = detect_proxmox_firewall(
                "table inet proxmox-firewall\ntable ip arsonist\n",
                &["pve-firewall.service"],
            );
            let teardown_tables = teardown_commands()
                .into_iter()
                .map(|cmd| (cmd[2].to_owned(), cmd[3].to_owned()))
                .collect();

            Facts {
                slot_v4_ok,
                slot_v6_ok,
                stack_v4_ok,
                stack_v6_ok,
                flush_rejected,
                policy_drop_rejected,
                foreign_table_rejected,
                unscoped_drop_rejected,
                pve_detected,
                teardown_tables,
            }
        }
        fn check(
            Facts {
                slot_v4_ok,
                slot_v6_ok,
                stack_v4_ok,
                stack_v6_ok,
                flush_rejected,
                policy_drop_rejected,
                foreign_table_rejected,
                unscoped_drop_rejected,
                pve_detected,
                teardown_tables,
            }: Facts,
        ) -> Result<(), String> {
            if !(slot_v4_ok && slot_v6_ok && stack_v4_ok && stack_v6_ok) {
                return Err(format!(
                    "expected all arsonist tables to pass coexistence check: {slot_v4_ok}/{slot_v6_ok}/{stack_v4_ok}/{stack_v6_ok}"
                ));
            }
            if !(flush_rejected
                && policy_drop_rejected
                && foreign_table_rejected
                && unscoped_drop_rejected)
            {
                return Err("coexistence validator failed to reject unsafe rules".into());
            }
            if !pve_detected {
                return Err("expected proxmox-firewall / pve-firewall detection".into());
            }
            let expected = vec![
                ("ip".to_string(), "arsonist".to_string()),
                ("ip6".to_string(), "arsonist".to_string()),
                ("ip".to_string(), "arsonist_stacks".to_string()),
                ("ip6".to_string(), "arsonist_stacks".to_string()),
            ];
            if teardown_tables != expected {
                return Err(format!(
                    "teardown touched unexpected tables: {teardown_tables:?}"
                ));
            }
            Ok(())
        }
        check(produce())
    }
}
