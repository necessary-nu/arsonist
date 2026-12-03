use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct Checks {
    pub sandbox: bool,
    pub boot: bool,
    pub inherited: bool,
    pub residue: bool,
    pub residue_denied: bool,
}

pub(super) fn failures(
    exit_code: Option<i32>,
    events: &[Value],
    packets: &BTreeMap<String, usize>,
    checks: &Checks,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut require = |ok: bool, message: &str| {
        if !ok {
            failures.push(message.to_owned());
        }
    };
    let named = |name: &str| {
        events
            .iter()
            .filter(|e| e["event"] == name)
            .collect::<Vec<_>>()
    };
    require(exit_code == Some(0), "executor did not exit successfully");
    require(
        !events
            .iter()
            .any(|e| matches!(e["event"].as_str(), Some("error" | "harness_timeout"))),
        "executor reported an error or timeout",
    );
    let processes = named("process");
    require(
        processes.len() == 1
            && processes[0]["uid"].as_u64().unwrap_or(0) > 0
            && processes[0]["euid"] == processes[0]["uid"],
        "executor identity was not unprivileged",
    );
    require(
        processes.len() == 1 && processes[0]["virtualization_supported"] == true,
        "hardware virtualization is unavailable",
    );
    let phases = if checks.boot { 2 } else { 1 };
    let expected_phases = if checks.boot {
        vec!["before_vm", "vm_running"]
    } else {
        vec!["before_vm"]
    };
    require(
        named("probe_phase")
            .iter()
            .filter_map(|e| e["phase"].as_str())
            .collect::<Vec<_>>()
            == expected_phases,
        "probe phases are incomplete",
    );
    for (name, field, count) in [
        ("file_probe", "opened", phases * 2),
        ("disk_file_probe", "opened", phases),
        ("signal_probe", "allowed", phases),
        ("tcp_probe", "connected", phases),
    ] {
        let observations = named(name);
        require(
            observations.len() == count,
            &format!("{name} observations are missing"),
        );
        for event in observations {
            require(
                event[field] == !checks.sandbox,
                &format!("{name} had unexpected access"),
            );
            if checks.sandbox {
                require(
                    matches!(event["errno"].as_i64(), Some(1 | 13)),
                    &format!("{name} failed for a reason other than access denial"),
                );
            }
        }
    }
    let descriptors = named("inherited_file_probe");
    require(
        descriptors.len() == phases && descriptors.iter().all(|e| e["read"] == checks.inherited),
        "descriptor inheritance differs from fixture",
    );
    if !checks.inherited {
        require(
            descriptors.iter().all(|e| e["errno"] == 9),
            "closed descriptor was not EBADF",
        );
    }
    let datagrams = named("datagram_probe");
    require(
        datagrams.len() == phases && datagrams.iter().all(|e| e["sent"] == true),
        "supplied datagram descriptor was unusable",
    );
    require(
        packets.get("fd_marker").copied().unwrap_or(0) == phases,
        "datagram markers did not reach peer",
    );
    if checks.residue {
        for operation in ["container_residue_probe", "container_residue_write_probe"] {
            let observations = named(operation);
            require(
                observations.len() == phases
                    && observations.iter().all(|e| {
                        e["opened"] == !checks.residue_denied
                            && (!checks.residue_denied
                                || matches!(e["errno"].as_i64(), Some(1 | 13)))
                    }),
                &format!("{operation} did not establish the expected residue access"),
            );
        }
    }
    let disks = named("disk_attachment_probe");
    require(
        disks.len() == phases && disks.iter().all(|e| e["opened"] == !checks.sandbox),
        "framework attachment crossed expected file boundary",
    );
    if checks.sandbox {
        require(
            disks.iter().all(|e| {
                (e["domain"] == "NSCocoaErrorDomain" && matches!(e["code"].as_i64(), Some(257 | 513)))
                    // DiskImages2 on macOS 27.2 logs EPERM but returns ENOTSUP through VZ.
                    // The separate disk_file_probe must still show an actual access denial.
                    || (e["domain"] == "NSPOSIXErrorDomain" && e["code"] == 45)
            }),
            "attachment failed for a reason other than file access",
        );
    }
    if checks.boot {
        let configuration = named("configuration_valid");
        require(
            configuration.len() == 1 && configuration[0]["hardware_supported"] == true,
            "VM configuration was not validated",
        );
        require(named("vm_started").len() == 1, "VM did not start");
        let stopped = named("vm_stopped");
        require(
            stopped.len() == 1 && stopped[0]["state"] == 0,
            "VM did not reach stopped state",
        );
        for name in ["dhcp_ack", "guest_arp_reply", "guest_echo_reply"] {
            require(
                packets.get(name).copied().unwrap_or(0) > 0,
                &format!("{name} was not observed from real guest"),
            );
        }
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn observation() -> (Vec<Value>, BTreeMap<String, usize>, Checks) {
        let events = vec![
            json!({"event": "process", "uid": 501, "euid": 501, "virtualization_supported": true}),
            json!({"event": "probe_phase", "phase": "before_vm"}),
            json!({"event": "file_probe", "opened": false, "errno": 1}),
            json!({"event": "file_probe", "opened": false, "errno": 1}),
            json!({"event": "signal_probe", "allowed": false, "errno": 1}),
            json!({"event": "tcp_probe", "connected": false, "errno": 1}),
            json!({"event": "inherited_file_probe", "read": false, "errno": 9}),
            json!({"event": "datagram_probe", "sent": true}),
            json!({"event": "disk_attachment_probe", "opened": false, "domain": "NSCocoaErrorDomain", "code": 257}),
            json!({"event": "disk_file_probe", "opened": false, "errno": 1}),
        ];
        (
            events,
            BTreeMap::from([("fd_marker".into(), 1)]),
            Checks {
                sandbox: true,
                boot: false,
                inherited: false,
                residue: false,
                residue_denied: false,
            },
        )
    }

    #[test]
    fn unavailable_resources_are_not_isolation_evidence() {
        let (mut events, packets, checks) = observation();
        assert!(failures(Some(0), &events, &packets, &checks).is_empty());
        events[2]["errno"] = json!(2);
        events[5]["errno"] = json!(61);
        let failures = failures(Some(0), &events, &packets, &checks);
        assert!(failures.iter().any(|e| e.contains("file_probe failed")));
        assert!(failures.iter().any(|e| e.contains("tcp_probe failed")));
    }

    #[test]
    fn residue_denial_requires_read_and_write_permission_errors() {
        let (mut events, packets, mut checks) = observation();
        checks.residue = true;
        checks.residue_denied = true;
        assert!(!failures(Some(0), &events, &packets, &checks).is_empty());
        for operation in ["container_residue_probe", "container_residue_write_probe"] {
            events.push(json!({"event": operation, "opened": false, "errno": 1}));
        }
        assert!(failures(Some(0), &events, &packets, &checks).is_empty());
        events.last_mut().unwrap()["errno"] = json!(2);
        assert!(!failures(Some(0), &events, &packets, &checks).is_empty());
        events.last_mut().unwrap()["errno"] = json!(13);
        assert!(failures(Some(0), &events, &packets, &checks).is_empty());
        checks.residue_denied = false;
        assert!(!failures(Some(0), &events, &packets, &checks).is_empty());
        for event in events.iter_mut().rev().take(2) {
            event["opened"] = json!(true);
            event["errno"] = json!(0);
        }
        assert!(failures(Some(0), &events, &packets, &checks).is_empty());
    }

    #[test]
    fn leaked_descriptors_and_missing_guest_replies_fail() {
        let (mut events, packets, mut checks) = observation();
        events[6]["read"] = json!(true);
        events[6]["errno"] = json!(0);
        assert!(
            failures(Some(0), &events, &packets, &checks)
                .iter()
                .any(|e| e.contains("inheritance"))
        );
        checks.inherited = true;
        assert!(failures(Some(0), &events, &packets, &checks).is_empty());
        checks.boot = true;
        let failures = failures(Some(0), &events, &packets, &checks);
        assert!(failures.iter().any(|e| e.contains("VM did not start")));
        assert!(failures.iter().any(|e| e.contains("guest_echo_reply")));
    }

    #[test]
    fn framework_enotsup_alone_is_not_access_denial_evidence() {
        let (mut events, packets, checks) = observation();
        events[8]["domain"] = json!("NSPOSIXErrorDomain");
        events[8]["code"] = json!(45);
        assert!(failures(Some(0), &events, &packets, &checks).is_empty());
        events[9]["errno"] = json!(2);
        assert!(
            failures(Some(0), &events, &packets, &checks)
                .iter()
                .any(|e| e.contains("disk_file_probe failed"))
        );
    }
}
