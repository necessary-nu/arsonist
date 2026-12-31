//! Who may run build steps on this host, and how much each may take.

use std::time::Duration;

use anyhow::{Result, ensure};

use crate::config::Sandbox;
use crate::sandbox::trust::Peer;

/// Resource limits validated against `[sandbox]` for one build step.
// [spec:ars:req:build.step.isolation]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepLimits {
    pub vcpus: u32,
    pub memory_mib: u64,
    pub scratch_bytes: u64,
    pub timeout: Duration,
}

/// Check that `peer` is permitted to run build steps and that requested
/// resources stay within the daemon's sandbox limits
/// ([spec:ars:req:build.step.isolation]).
// [spec:ars:req:build.step.isolation]
pub fn authorize_build_step(
    peer: &Peer,
    sandbox: &Sandbox,
    req_vcpus: Option<u32>,
    req_memory_mib: Option<u64>,
    req_scratch_bytes: Option<u64>,
    req_timeout_secs: Option<u64>,
) -> Result<StepLimits> {
    ensure!(
        peer.build,
        "peer is not permitted to run build steps on this daemon"
    );
    let default_vcpus = sandbox.vcpus.unwrap_or(2);
    let max_vcpus = sandbox.max_vcpus.unwrap_or(default_vcpus);
    let vcpus = req_vcpus.unwrap_or(default_vcpus);
    ensure!(
        vcpus >= 1 && vcpus <= max_vcpus,
        "requested {vcpus} vCPUs exceeds sandbox limit ({max_vcpus})"
    );

    let default_mem = sandbox.memory.map(|s| s.0 >> 20).unwrap_or(2048);
    let max_mem = sandbox.max_memory.map(|s| s.0 >> 20).unwrap_or(default_mem);
    let memory_mib = req_memory_mib.unwrap_or(default_mem);
    ensure!(
        memory_mib >= 128 && memory_mib <= max_mem,
        "requested {memory_mib} MiB memory exceeds sandbox limit ({max_mem} MiB)"
    );

    let max_scratch = sandbox.scratch.0;
    let scratch_bytes = req_scratch_bytes.unwrap_or(max_scratch);
    ensure!(
        scratch_bytes <= max_scratch,
        "requested scratch size {scratch_bytes} exceeds sandbox limit ({max_scratch})"
    );

    let max_timeout = sandbox.timeout_secs;
    let timeout_secs = req_timeout_secs.unwrap_or(max_timeout);
    ensure!(
        timeout_secs >= 1 && timeout_secs <= max_timeout,
        "requested timeout {timeout_secs}s exceeds sandbox limit ({max_timeout}s)"
    );

    Ok(StepLimits {
        vcpus,
        memory_mib,
        scratch_bytes,
        timeout: Duration::from_secs(timeout_secs),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Size;
    #[cfg(not(unix))]
    use crate::sandbox::trust::Scope;
    #[cfg(unix)]
    use crate::{config::DaemonTrust, sandbox::trust::Access};

    // [spec:ars:req:build.step.isolation/test]
    #[test]
    fn daemon_authorizes_build_peers_and_enforces_limits() -> Result<()> {
        struct Facts {
            unlisted_peer_refused: bool,
            listed_build_peer_admitted: bool,
            excessive_vcpus_or_timeout_refused: bool,
            valid_limits_accepted: bool,
        }

        fn produce() -> Facts {
            let sandbox = Sandbox {
                vcpus: Some(2),
                max_vcpus: Some(4),
                memory: Some(Size(2 << 30)),
                max_memory: Some(Size(4 << 30)),
                timeout_secs: 600,
                ..Default::default()
            };

            #[cfg(unix)]
            let (denied_peer, allowed_peer) = {
                let access = Access {
                    allowed_uids: vec![1000, 1001],
                    system_uid: 0,
                    ssh_agent_peers: vec![],
                    build_peers: vec![1001],
                    trust: DaemonTrust::PerPeer,
                };
                (
                    access.admit_uid(1000).unwrap(),
                    access.admit_uid(1001).unwrap(),
                )
            };
            #[cfg(not(unix))]
            let (denied_peer, allowed_peer) = (
                Peer {
                    scope: Scope::All,
                    ssh_agent: false,
                    build: false,
                },
                Peer::in_process(),
            );

            let unlisted_peer_refused =
                authorize_build_step(&denied_peer, &sandbox, None, None, None, None).is_err();
            let valid = authorize_build_step(
                &allowed_peer,
                &sandbox,
                Some(4),
                Some(2048),
                None,
                Some(300),
            );
            let listed_build_peer_admitted = valid.is_ok();
            let valid_limits_accepted = valid
                .map(|l| {
                    l.vcpus == 4 && l.memory_mib == 2048 && l.timeout == Duration::from_secs(300)
                })
                .unwrap_or(false);
            let excessive_vcpus_or_timeout_refused =
                authorize_build_step(&allowed_peer, &sandbox, Some(8), None, None, None).is_err()
                    && authorize_build_step(&allowed_peer, &sandbox, None, None, None, Some(900))
                        .is_err();

            Facts {
                unlisted_peer_refused,
                listed_build_peer_admitted,
                excessive_vcpus_or_timeout_refused,
                valid_limits_accepted,
            }
        }

        fn check(
            Facts {
                unlisted_peer_refused,
                listed_build_peer_admitted,
                excessive_vcpus_or_timeout_refused,
                valid_limits_accepted,
            }: Facts,
        ) -> Result<()> {
            ensure!(unlisted_peer_refused);
            ensure!(listed_build_peer_admitted);
            ensure!(excessive_vcpus_or_timeout_refused);
            ensure!(valid_limits_accepted);
            Ok(())
        }

        check(produce())
    }
}
