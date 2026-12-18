//! What `GET /v1/health` reports of the sandbox backend: whether it could
//! boot a run as it answers, what it would boot, and the room it has.

use std::path::Path;

use arsonist_boot::{BOOT_PROTOCOL_VERSION, boot_protocol_of};
use arsonist_client::{
    API_VERSION, BackendStatus, Capacity, HealthStatus, InitStatus, KernelStatus,
    MIN_CLIENT_API_VERSION, Problem,
};

use crate::{
    backend::Backend,
    config::Config,
    elf, images,
    registry::sha256_hex,
    sandbox::{runtime::SandboxManager, trust::Scope},
};

fn problem(check: &str, message: impl Into<String>) -> Problem {
    Problem {
        check: check.into(),
        message: message.into(),
    }
}

fn health(active_runs: usize, problems: Vec<Problem>) -> HealthStatus {
    HealthStatus {
        ok: true,
        version: env!("CARGO_PKG_VERSION").into(),
        api_version: API_VERSION,
        min_client_api_version: MIN_CLIENT_API_VERSION,
        active_runs,
        ready: problems.is_empty(),
        problems,
        backend: None,
        capacity: None,
    }
}

/// The health of a backend that cannot tell whether it could boot a run.
// [spec:ars:req:sandbox.daemon.readiness]
pub(crate) fn unknown(active_runs: usize) -> HealthStatus {
    health(
        active_runs,
        vec![problem(
            "backend",
            "this backend does not report whether it can boot a run",
        )],
    )
}

/// What keeps this host from running the configured backend's VMs.
// [spec:ars:req:sandbox.daemon.readiness]
pub fn host_problems(config: &Config) -> Vec<Problem> {
    if let Err(e) = config.backend.check_host() {
        return vec![problem("host", format!("{e:#}"))];
    }
    let mut problems = Vec::new();
    match config.backend {
        Backend::Firecracker => {
            if !Path::new("/dev/kvm").exists() {
                problems.push(problem("host", "/dev/kvm is missing"));
            }
            let fc = &config.firecracker;
            for (what, path) in [("firecracker", &fc.firecracker), ("jailer", &fc.jailer)] {
                if !path.is_file() {
                    let at = path.display();
                    problems.push(problem("host", format!("no {what} at {at}")));
                }
            }
        }
        Backend::WindowsKvm => {
            let prereqs = crate::host::windows_kvm_prereqs(config);
            if let Err(e) = crate::host::validate_windows_kvm_prereqs(&prereqs) {
                problems.push(problem("host", format!("{e:#}")));
            }
        }
        Backend::Crabapple | Backend::WindowsContainer | Backend::WindowsHyperv => {}
    }
    problems
}

/// The kernel generation a Linux run would boot.
// [spec:ars:req:sandbox.daemon.readiness]
pub fn kernel_status(config: &Config, problems: &mut Vec<Problem>) -> KernelStatus {
    let image = config.kernel.image.clone();
    let pinned = match images::current_kernel(config, config.sandbox_platform()) {
        Ok(Some(version)) => Some(version.meta.image),
        Ok(None) => {
            let msg = format!("{image} is not converted yet: run `arsonist images pull`");
            problems.push(problem("kernel", msg));
            None
        }
        Err(e) => {
            problems.push(problem("kernel", format!("{e:#}")));
            None
        }
    };
    KernelStatus { image, pinned }
}

/// The guest init a Linux run would boot, checked as a boot checks it.
// [spec:ars:req:sandbox.daemon.readiness]
pub fn init_status(
    configured: Option<&Path>,
    platform: crate::registry::Platform,
    problems: &mut Vec<Problem>,
) -> InitStatus {
    let mut status = InitStatus {
        path: String::new(),
        sha256: None,
        boot_protocol: None,
        expected_boot_protocol: BOOT_PROTOCOL_VERSION,
    };
    let path = match elf::init_path(configured) {
        Ok(path) => path,
        Err(e) => {
            problems.push(problem("init", format!("{e:#}")));
            return status;
        }
    };
    status.path = path.display().to_string();
    match std::fs::read(&path) {
        Ok(init) => {
            status.sha256 = Some(sha256_hex(&init));
            status.boot_protocol = boot_protocol_of(&init);
            if let Err(e) = elf::check_init(&init, platform) {
                let msg = format!("{}, unusable: {e:#}", path.display());
                problems.push(problem("init", msg));
            }
        }
        Err(_) => problems.push(problem("init", elf::describe_init(&path))),
    }
    status
}

impl SandboxManager {
    /// Whether a run could boot as this answers, what it would boot, and
    /// the room left. Only a caller that reaches every run learns how many
    /// there are.
    // [spec:ars:req:sandbox.daemon.readiness]
    pub fn health_in(&self, scope: &Scope) -> HealthStatus {
        let config = self.config();
        let sandbox = config
            .sandbox
            .as_ref()
            .expect("a SandboxManager has a [sandbox]");
        let mut problems = host_problems(config);
        let mut backend = BackendStatus {
            name: config.backend.name().into(),
            kernel: None,
            init: None,
        };
        if config.sandbox_platform().is_linux() {
            backend.kernel = Some(kernel_status(config, &mut problems));
            backend.init = Some(init_status(
                self.linux_init_path(),
                config.sandbox_platform(),
                &mut problems,
            ));
        }
        if self.slots_in_use() >= sandbox.max_concurrent as usize {
            let msg = format!("all {} sandbox slots are busy", sandbox.max_concurrent);
            problems.push(problem("capacity", msg));
        }
        let active_runs = self.list_runs_in(scope).len();
        let capacity = Capacity {
            max_concurrent: sandbox.max_concurrent,
            active_runs,
            active_runs_total: (*scope == Scope::All).then(|| self.list_runs().len()),
            max_vcpus: sandbox.max_vcpus(),
            max_memory_mib: sandbox.max_memory_mib(),
            max_scratch_mib: sandbox.scratch.0 >> 20,
        };
        HealthStatus {
            backend: Some(backend),
            capacity: Some(capacity),
            ..health(active_runs, problems)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::sandbox::{
        runtime::{RunRequest, validate_request},
        trust::Tenant,
    };

    fn config(state_dir: &Path, extra: &str) -> Config {
        let text = format!(
            "state_dir = {:?}\n\n[runner]\ncommand = [\"/bin/true\"]\n\n[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\nmax_concurrent = 1\nscratch = \"1G\"\n{extra}",
            state_dir.display().to_string()
        );
        Config::parse(&text, Path::new("c.toml"), 8).unwrap()
    }

    fn checks(health: &HealthStatus) -> Vec<&str> {
        health.problems.iter().map(|p| p.check.as_str()).collect()
    }

    // [spec:ars:req:sandbox.daemon.readiness/test]
    #[test]
    fn a_missing_kernel_and_init_are_named() {
        let dir = std::env::temp_dir().join(format!("arsonist-health-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let init = dir.join("arsonist-init");
        let extra = format!("\n[firecracker]\ninit = {:?}\n", init.display().to_string());
        let manager = SandboxManager::new(config(&dir, &extra).into()).unwrap();

        let health = manager.health_in(&Scope::All);
        assert!(health.ok && !health.ready);
        assert_eq!((health.api_version, health.min_client_api_version), (2, 1));
        let found = checks(&health);
        assert!(
            found.contains(&"kernel") && found.contains(&"init"),
            "{found:?}"
        );
        let backend = health.backend.as_ref().unwrap();
        assert_eq!(backend.name, "firecracker");
        assert_eq!(backend.kernel.as_ref().unwrap().pinned, None);
        let init_status = backend.init.as_ref().unwrap();
        assert_eq!(init_status.path, init.display().to_string());
        assert_eq!(
            (
                init_status.boot_protocol,
                init_status.expected_boot_protocol
            ),
            (None, BOOT_PROTOCOL_VERSION)
        );

        fs::write(
            &init,
            elf::test_elf_for(1, Some(BOOT_PROTOCOL_VERSION), elf::EM_X86_64),
        )
        .unwrap();
        let health = manager.health_in(&Scope::All);
        assert!(!checks(&health).contains(&"init"), "{:?}", health.problems);
        let init_status = health.backend.unwrap().init.unwrap();
        assert_eq!(init_status.boot_protocol, Some(BOOT_PROTOCOL_VERSION));
        assert_eq!(init_status.sha256.unwrap().len(), 64);

        fs::write(
            &init,
            elf::test_elf_for(1, Some(BOOT_PROTOCOL_VERSION + 1), elf::EM_X86_64),
        )
        .unwrap();
        let health = manager.health_in(&Scope::All);
        assert!(checks(&health).contains(&"init"), "{:?}", health.problems);
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:sandbox.daemon.readiness/test]
    #[test]
    fn capacity_tells_peers_only_their_runs() {
        let dir = std::env::temp_dir().join(format!("arsonist-cap-{}", std::process::id()));
        let manager = SandboxManager::new(config(&dir, "").into()).unwrap();
        let mine = Scope::Tenant(Tenant::uid(1000));
        let capacity = manager.health_in(&mine).capacity.unwrap();
        assert_eq!(capacity.max_concurrent, 1);
        assert_eq!(
            (capacity.active_runs, capacity.active_runs_total),
            (0, None)
        );
        assert_eq!((capacity.max_vcpus, capacity.max_memory_mib), (8, 2048));
        assert_eq!(capacity.max_scratch_mib, 1024);
        let all = manager.health_in(&Scope::All).capacity.unwrap();
        assert_eq!(all.active_runs_total, Some(0));

        let _lease = manager.slots.acquire().unwrap();
        let busy = manager.health_in(&mine);
        assert!(!busy.ready);
        assert!(checks(&busy).contains(&"capacity"), "{:?}", busy.problems);
    }

    // [spec:ars:req:sandbox.daemon.readiness/test]
    #[test]
    fn unknown_backends_are_not_ready() {
        let health = unknown(3);
        assert!(health.ok && !health.ready);
        assert_eq!(health.active_runs, 3);
        assert_eq!(checks(&health), ["backend"]);
    }

    // [spec:ars:req:sandbox.daemon.readiness/test]
    #[test]
    fn runs_stay_within_the_sandbox_maxima() {
        let dir = std::env::temp_dir().join(format!("arsonist-max-{}", std::process::id()));
        let cfg = config(&dir, "");
        let sandbox = cfg.sandbox.as_ref().unwrap();
        assert_eq!((sandbox.max_vcpus(), sandbox.max_memory_mib()), (8, 2048));
        let ask = |vcpus, memory_mib| RunRequest {
            command: Some(vec!["/bin/true".into()]),
            vcpus,
            memory_mib,
            ..RunRequest::new("ghcr.io/example/worker:latest")
        };
        assert!(validate_request(&cfg, &ask(Some(8), Some(2048))).is_ok());
        assert!(validate_request(&cfg, &ask(Some(10), None)).is_err());
        assert!(validate_request(&cfg, &ask(None, Some(2049))).is_err());

        let roomy = Config::parse(
            "[runner]\ncommand = [\"/bin/true\"]\n\n[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\nvcpus = 2\nmax_vcpus = 16\nmemory = \"1G\"\nmax_memory = \"8G\"\n",
            Path::new("c.toml"),
            8,
        )
        .unwrap();
        let out = validate_request(&roomy, &ask(None, None)).unwrap();
        assert_eq!((out.vcpus, out.memory_mib), (2, 1024));
        assert!(validate_request(&roomy, &ask(Some(16), Some(8192))).is_ok());
        for bad in [
            "max_vcpus = 1\nvcpus = 2",
            "max_memory = \"1G\"\nmemory = \"2G\"",
        ] {
            let text = format!(
                "[runner]\ncommand = [\"/bin/true\"]\n\n[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\n{bad}\n"
            );
            assert!(
                Config::parse(&text, Path::new("c.toml"), 8).is_err(),
                "{bad}"
            );
        }
    }
}
