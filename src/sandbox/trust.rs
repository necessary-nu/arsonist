//! Who a daemon peer is, and which runs and volumes it reaches.

use anyhow::Result;

use crate::config::{self, DaemonTrust};

pub use arsonist_client::Tenant;

/// Which runs and volumes a caller reaches.
// [spec:ars:req:sandbox.daemon.trust-domain]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every run, and the shared volumes: system principals, peers the
    /// configuration declares mutually trusted, and callers in the
    /// daemon's own process.
    All,
    /// Only the runs this tenant started, and its own volumes.
    Tenant(Tenant),
}

impl Scope {
    pub fn tenant(&self) -> Option<&Tenant> {
        match self {
            Self::All => None,
            Self::Tenant(tenant) => Some(tenant),
        }
    }

    pub fn reaches(&self, owner: Option<&Tenant>) -> bool {
        match self {
            Self::All => true,
            Self::Tenant(tenant) => owner == Some(tenant),
        }
    }
}

/// Who asked for a run: the runs and volumes they reach, whether the run may
/// sign with the host's SSH agent, and whether they may execute build steps.
// [spec:ars:req:sandbox.run.ssh-agent-grant]
// [spec:ars:req:build.step.isolation]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub scope: Scope,
    pub ssh_agent: bool,
    pub build: bool,
}

impl Peer {
    /// A caller in the daemon's own process, as privileged as the daemon.
    pub fn in_process() -> Self {
        Self {
            scope: Scope::All,
            ssh_agent: true,
            build: true,
        }
    }
}

/// Which peers the daemon admits, and what each reaches.
// [spec:ars:req:sandbox.daemon.trust-domain]
#[derive(Debug, Clone)]
pub struct Access {
    /// Peer UIDs the socket admits besides root; empty admits only
    /// `system_uid`.
    #[cfg(unix)]
    pub allowed_uids: Vec<u32>,
    /// The daemon's own UID, a system principal like root.
    #[cfg(unix)]
    pub system_uid: u32,
    /// Peer UIDs whose runs get the host's SSH signing agent besides
    /// system principals'.
    #[cfg(unix)]
    pub ssh_agent_peers: Vec<u32>,
    /// Peer UIDs permitted to execute image build steps besides system
    /// principals.
    // [spec:ars:req:build.step.isolation]
    #[cfg(unix)]
    pub build_peers: Vec<u32>,
    /// Client SIDs or SDDL aliases the pipe admits besides SYSTEM and
    /// Administrators.
    #[cfg(not(unix))]
    pub allowed_sids: Vec<String>,
    pub trust: DaemonTrust,
}

impl Access {
    pub fn from_config(sandbox: &config::Sandbox) -> Self {
        Self {
            #[cfg(unix)]
            allowed_uids: sandbox.allowed_uids.clone(),
            #[cfg(unix)]
            system_uid: nix::unistd::geteuid().as_raw(),
            #[cfg(unix)]
            ssh_agent_peers: sandbox.ssh_agent_peers.clone(),
            #[cfg(unix)]
            build_peers: sandbox.build_peers.clone(),
            #[cfg(not(unix))]
            allowed_sids: sandbox.allowed_sids.clone(),
            trust: sandbox.trust,
        }
    }

    /// What a Unix peer reaches and may use, or `None` when the socket must
    /// not admit it.
    // [spec:ars:req:sandbox.daemon.trust-domain]
    // [spec:ars:req:sandbox.run.ssh-agent-grant]
    #[cfg(unix)]
    pub fn admit_uid(&self, peer: u32) -> Option<Peer> {
        if !super::daemon::uid_permitted(peer, &self.allowed_uids, self.system_uid) {
            return None;
        }
        let system = peer == 0 || peer == self.system_uid;
        let scope = if system || self.trust == DaemonTrust::Shared {
            Scope::All
        } else {
            Scope::Tenant(Tenant::uid(peer))
        };
        Some(Peer {
            scope,
            ssh_agent: system || self.ssh_agent_peers.contains(&peer),
            build: system || self.build_peers.contains(&peer),
        })
    }

    /// What a pipe client the pipe's DACL admitted reaches. `identify`
    /// reads its token: its user SID, and whether it is LocalSystem or an
    /// elevated Administrator. Trusted peers need no identifying. Windows
    /// runs never get the SSH agent, so no client is granted it.
    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub fn admit_pipe_client(
        &self,
        identify: impl FnOnce() -> Result<(String, bool)>,
    ) -> Result<Peer> {
        let (scope, build) = if self.trust == DaemonTrust::Shared {
            (Scope::All, true)
        } else {
            match identify()? {
                (_, true) => (Scope::All, true),
                (sid, false) => (Scope::Tenant(Tenant::try_from(sid)?), false),
            }
        };
        Ok(Peer {
            scope,
            ssh_agent: false,
            build,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.daemon.trust-domain/test]
    #[test]
    fn a_tenant_reaches_only_its_own_runs() {
        let (a, b) = (Tenant::uid(1000), Tenant::uid(1001));
        let scope = Scope::Tenant(a.clone());
        assert!(scope.reaches(Some(&a)));
        assert!(!scope.reaches(Some(&b)));
        assert!(
            !scope.reaches(None),
            "runs of system principals stay theirs"
        );
        assert!(Scope::All.reaches(Some(&a)) && Scope::All.reaches(None));
    }

    // [spec:ars:req:sandbox.daemon.trust-domain/test]
    #[cfg(unix)]
    #[test]
    fn listing_several_uids_keeps_each_apart() {
        let mut access = Access {
            allowed_uids: vec![1000, 1001],
            system_uid: 0,
            ssh_agent_peers: vec![],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        let scope = |access: &Access, uid| access.admit_uid(uid).map(|peer| peer.scope);
        assert_eq!(scope(&access, 1000), Some(Scope::Tenant(Tenant::uid(1000))));
        assert_eq!(scope(&access, 1001), Some(Scope::Tenant(Tenant::uid(1001))));
        assert_eq!(scope(&access, 1002), None);
        assert_eq!(scope(&access, 0), Some(Scope::All));

        access.trust = DaemonTrust::Shared;
        assert_eq!(scope(&access, 1000), Some(Scope::All));
        assert_eq!(scope(&access, 1002), None);

        let own = Access {
            allowed_uids: vec![],
            system_uid: 501,
            ssh_agent_peers: vec![],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        assert_eq!(scope(&own, 501), Some(Scope::All), "the daemon's own UID");
        assert_eq!(scope(&own, 502), None);
    }

    // [spec:ars:req:sandbox.run.ssh-agent-grant/test]
    #[cfg(unix)]
    #[test]
    fn only_listed_peers_sign_with_the_agent() {
        let mut access = Access {
            allowed_uids: vec![501, 1000, 1001],
            system_uid: 501,
            ssh_agent_peers: vec![1001],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        let agent = |access: &Access, uid| access.admit_uid(uid).map(|peer| peer.ssh_agent);
        assert_eq!(agent(&access, 1000), Some(false));
        assert_eq!(agent(&access, 1001), Some(true));
        assert_eq!(agent(&access, 0), Some(true), "root is a system principal");
        assert_eq!(agent(&access, 501), Some(true), "so is the daemon's UID");
        access.trust = DaemonTrust::Shared;
        assert_eq!(
            agent(&access, 1000),
            Some(false),
            "trusting a peer with every run does not lend it the host's key"
        );
        assert!(Peer::in_process().ssh_agent);
        let default = Access::from_config(&config::Sandbox::default());
        assert!(default.ssh_agent_peers.is_empty());
    }

    // [spec:ars:req:sandbox.daemon.trust-domain/test]
    #[test]
    fn pipe_clients_are_bound_to_their_sid() {
        let access = |trust| Access {
            #[cfg(unix)]
            allowed_uids: vec![],
            #[cfg(unix)]
            system_uid: 0,
            #[cfg(unix)]
            ssh_agent_peers: vec![],
            #[cfg(unix)]
            build_peers: vec![],
            #[cfg(not(unix))]
            allowed_sids: vec!["BU".into()],
            trust,
        };
        let sid = "S-1-5-21-100-200-300-1001";
        let client = |system| move || Ok((sid.to_owned(), system));
        let per_peer = access(DaemonTrust::PerPeer);
        assert_eq!(
            per_peer.admit_pipe_client(client(false)).unwrap().scope,
            Scope::Tenant(Tenant::try_from(sid.to_owned()).unwrap())
        );
        assert_eq!(
            per_peer.admit_pipe_client(client(true)).unwrap().scope,
            Scope::All
        );
        assert!(
            per_peer
                .admit_pipe_client(|| anyhow::bail!("anonymous client"))
                .is_err(),
            "an unidentified client is refused"
        );
        let shared = access(DaemonTrust::Shared);
        assert_eq!(
            shared
                .admit_pipe_client(|| unreachable!("trusted peers need no identifying"))
                .unwrap()
                .scope,
            Scope::All
        );
    }

    #[cfg(unix)]
    mod daemon {
        use std::{
            sync::{Arc, Mutex, atomic::AtomicBool, atomic::Ordering},
            thread,
            time::Duration,
        };

        use super::*;
        use crate::sandbox::{
            daemon::{Client, Limits, SandboxBackend, serve_until},
            network::NetworkMode,
            runtime::{ActiveRunInfo, RunIo, RunOutcome, RunRequest},
            volumes::VolumeInfo,
        };

        /// Records the scope of every operation the daemon hands it.
        #[derive(Default)]
        struct Scopes(Mutex<Vec<Scope>>);

        impl Scopes {
            fn saw(&self, scope: &Scope) {
                self.0.lock().unwrap().push(scope.clone());
            }
        }

        impl SandboxBackend for Scopes {
            fn run(
                &self,
                peer: &Peer,
                _: &RunRequest,
                _: RunIo,
                on_started: Box<dyn FnOnce(&arsonist_client::Started) + Send>,
            ) -> Result<RunOutcome> {
                self.saw(&peer.scope);
                on_started(&arsonist_client::Started {
                    id: "run-1".into(),
                    ..Default::default()
                });
                Ok(RunOutcome {
                    exit_code: 0,
                    timed_out: false,
                    cancelled: false,
                })
            }
            fn cancel(&self, scope: &Scope, _: &str, _: bool) -> bool {
                self.saw(scope);
                true
            }
            fn cancel_all(&self, _: bool) {}
            fn list_runs(&self, scope: &Scope) -> Vec<ActiveRunInfo> {
                self.saw(scope);
                vec![]
            }
            fn list_volumes(&self, scope: &Scope) -> Result<Vec<VolumeInfo>> {
                self.saw(scope);
                Ok(vec![])
            }
            fn delete_volume(&self, scope: &Scope, _: &str) -> Result<bool> {
                self.saw(scope);
                Ok(true)
            }
        }

        /// The scopes a daemon hands its backend while this process, a peer
        /// other than the daemon itself, asks for each operation once.
        fn scopes_seen(trust: DaemonTrust) -> Vec<Scope> {
            let me = nix::unistd::geteuid().as_raw();
            let dir = nix::unistd::mkdtemp("/tmp/arsonist-trust-XXXXXX").unwrap();
            let sock = dir.join("daemon.sock");
            let backend = Arc::new(Scopes::default());
            let shutdown = Arc::new(AtomicBool::new(false));
            let access = Access {
                allowed_uids: vec![me],
                system_uid: me.wrapping_add(1),
                ssh_agent_peers: vec![],
                build_peers: vec![],
                trust,
            };
            let limits = Limits {
                requests: 4,
                streams: 4,
                request_timeout: Duration::from_secs(5),
            };
            let server = {
                let (sock, backend, shutdown) = (sock.clone(), backend.clone(), shutdown.clone());
                thread::spawn(move || {
                    serve_until(&sock, backend, access, limits, shutdown).unwrap()
                })
            };
            while !sock.exists() {
                thread::sleep(Duration::from_millis(10));
            }
            let client = Client::new(sock).served_by(me);
            client.health().unwrap();
            client.list_runs().unwrap();
            client.list_volumes().unwrap();
            assert!(client.delete_volume("tenant_a").unwrap());
            assert!(client.cancel_run("run-1", false).unwrap());
            let request = RunRequest {
                command: Some(vec!["/bin/true".into()]),
                network: NetworkMode::None,
                stdio: false,
                ..RunRequest::new("img")
            };
            client.run_ndjson(&request, |_| {}).unwrap();
            shutdown.store(true, Ordering::Release);
            server.join().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            backend.0.lock().unwrap().clone()
        }

        // [spec:ars:req:sandbox.daemon.trust-domain/test]
        #[test]
        fn daemon_binds_every_operation_to_the_peer() {
            let me = nix::unistd::geteuid().as_raw();
            if me == 0 {
                eprintln!("skipped: root is a system principal");
                return;
            }
            let per_peer = scopes_seen(DaemonTrust::PerPeer);
            assert_eq!(per_peer.len(), 6, "{per_peer:?}");
            assert!(
                per_peer
                    .iter()
                    .all(|s| *s == Scope::Tenant(Tenant::uid(me))),
                "{per_peer:?}"
            );
            let shared = scopes_seen(DaemonTrust::Shared);
            assert_eq!(shared, vec![Scope::All; 6]);
        }
    }
}
