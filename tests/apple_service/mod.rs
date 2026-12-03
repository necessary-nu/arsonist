use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use arsonist::{
    config::Config,
    launchd::{self, Services},
};

struct LoadedJob(String);

impl Drop for LoadedJob {
    fn drop(&mut self) {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn exercise(path: &Path) -> anyhow::Result<()> {
    let config = Config::load(path).unwrap();
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let user = nix::unistd::User::from_uid(uid).unwrap().unwrap();
    let mut services = Services::new(
        &config,
        Path::new(env!("CARGO_BIN_EXE_arsonist")),
        uid.as_raw(),
        &user.dir,
    )
    .unwrap();
    services.directory = config.state_dir.join("temporary-launchd");
    services
        .jobs
        .retain(|job| job.label.ends_with(".slot.macos-1"));
    assert_eq!(services.jobs.len(), 1);
    assert_eq!(services.domain, format!("user/{uid}"));
    services.jobs[0].plist["EnvironmentVariables"] = serde_json::json!({
        super::apple_confinement::ENV_CANARY: "synthetic host secret",
        super::apple_confinement::INPUT: std::env::var(super::apple_confinement::INPUT).unwrap(),
    });
    let label = services.jobs[0].label.clone();
    let target = format!("{}/{}", services.domain, label);
    let guard = LoadedJob(target.clone());
    launchd::install(&config, &services).unwrap();
    launchd::install(&config, &services).unwrap();
    let plist = services.directory.join(format!("{label}.plist"));
    assert!(plist.is_file());
    let log_path = config.state_dir.join("logs/slot.macos-1.log");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains("starting macOS guest") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "launchd slot did not launch: {log}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let record = config.state_dir.join("slots/macos-1/active.json");
    let owned: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let directory = PathBuf::from(owned["directory"].as_str().unwrap());
    let supervisor = owned["supervisor_pid"].as_u64().unwrap() as i32;
    let confinement = super::apple_confinement::inspect(
        &arsonist::apple::sandbox::executable(owned["boot_id"].as_str().unwrap())?,
        supervisor,
    );
    let access = super::apple_confinement::verify(&directory);
    let published = fs::read(&plist).unwrap();
    let original = services.jobs[0].plist.clone();
    services.jobs[0].plist["Umask"] = 18.into();
    assert!(launchd::install(&config, &services).is_err());
    assert_eq!(fs::read(&plist).unwrap(), published);
    assert!(record.exists());
    services.jobs[0].plist = original;
    services.jobs.clear();
    launchd::install(&config, &services).unwrap();
    loop {
        let absent = nix::sys::signal::kill(nix::unistd::Pid::from_raw(supervisor), None)
            == Err(nix::errno::Errno::ESRCH);
        if absent {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "retired service did not exit: {}",
            fs::read_to_string(&log_path).unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!record.exists(), "retirement must release boot ownership");
    assert!(
        !directory.exists(),
        "retirement must dispose private boot state"
    );
    assert!(!plist.exists());
    assert!(
        !Command::new("/bin/launchctl")
            .args(["print", &target])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    drop(guard);
    confinement.and(access)
}
