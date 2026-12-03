use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    time::{Duration, Instant},
};

use arsonist::apple::{executor::Executor, image, link::Link};
use crabapple::protocol::{Action, State};

#[test]
fn production_preparation_separates_and_removes_executor_state() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    if let Some(status) = super::apple_confinement::seed_environment() {
        assert!(status.success());
        return;
    }
    let executable = PathBuf::from(std::env::var_os("CRABAPPLE_EXECUTABLE").unwrap());
    let source = PathBuf::from(std::env::var_os("CRABAPPLE_TEST_IMAGE").unwrap());
    let originals = ["disk.img", "nvram.bin"].map(|name| super::fingerprint(&source.join(name)));
    let (config, _) = super::fixture(&source, &executable, uid.as_raw());
    let boots: Vec<_> = (0..2)
        .map(|_| image::prepare(&config, &config.slots[0]).unwrap().unwrap())
        .collect();
    let containers: Vec<_> = boots
        .iter()
        .map(|boot| boot.launch.directory.ancestors().nth(3).unwrap().to_owned())
        .collect();
    assert_ne!(containers[0], containers[1]);
    assert_ne!(boots[0].executable, boots[1].executable);
    for boot in &boots {
        for path in boot.executable.ancestors().take(5) {
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o755);
        }
    }
    let files: Vec<_> = containers
        .iter()
        .map(|container| {
            [
                "Data/tmp/sibling-state",
                "Data/Library/Caches/sibling-state",
            ]
            .map(|name| {
                let path = container.join(name);
                let file = fs::File::create_new(&path).unwrap();
                file.set_len(1024 * 1024).unwrap();
                fs::File::open(&path).unwrap();
                fs::OpenOptions::new().write(true).open(&path).unwrap();
                path
            })
        })
        .collect();
    let mut links = vec![];
    let mut executors = vec![];
    for (index, boot) in boots.iter().enumerate() {
        let path = boot.launch.directory.join("confinement-test.json");
        let mut input: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        input["forbidden_files"] = serde_json::to_value(&files[1 - index]).unwrap();
        fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        let (link, endpoint) = Link::new(config.network.subnet.slot(0).unwrap()).unwrap();
        let mut executor =
            Executor::spawn(&boot.executable, &boot.launch, endpoint, boot.uid).unwrap();
        executor.command(Action::Start).unwrap();
        executor
            .wait_for(State::Running, Duration::from_secs(40))
            .unwrap();
        links.push(link);
        executors.push(executor);
    }
    let deadline = Instant::now() + Duration::from_secs(90);
    while links.iter().any(|link| link.statistics.dhcp_acks == 0) {
        assert!(
            Instant::now() < deadline,
            "both guests must use their assigned NICs"
        );
        for link in &mut links {
            link.poll().unwrap();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let observed: Vec<_> = boots
        .iter()
        .map(|boot| {
            fs::read_to_string(boot.launch.directory.join("confinement-results.jsonl")).unwrap()
        })
        .collect();
    for executor in &mut executors {
        executor.command(Action::Stop).unwrap();
    }
    for executor in &mut executors {
        executor
            .wait_for(State::Stopped, Duration::from_secs(40))
            .unwrap();
        assert!(executor.finish(Duration::from_secs(40)).unwrap().success());
    }
    for (boot, container) in boots.iter().zip(&containers) {
        let bundle = boot.executable.ancestors().nth(4).unwrap();
        let scripts = container
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("Application Scripts")
            .join(container.file_name().unwrap());
        boot.discard().unwrap();
        assert!(!container.exists() && !bundle.exists() && !scripts.exists());
    }
    for text in observed {
        verify(&text);
    }
    for (name, original) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
        assert_eq!(super::fingerprint(&source.join(name)), original);
    }
    let next = image::prepare(&config, &config.slots[0]).unwrap().unwrap();
    let next_container = next.launch.directory.ancestors().nth(3).unwrap();
    assert!(containers.iter().all(|previous| previous != next_container));
    assert!(!next_container.join("Data/tmp/sibling-state").exists());
    next.discard().unwrap();
    fs::remove_dir_all(config.state_dir).unwrap();
}

fn verify(text: &str) {
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2);
    for (record, phase) in records.iter().zip(["before_vm", "running"]) {
        assert_eq!(record["phase"], phase);
        assert_eq!(record["stderr"]["access"], libc::O_WRONLY, "{record}");
        assert_eq!(record["stderr"]["read"], libc::EBADF, "{record}");
        assert_eq!(record["stderr"]["write"], 0, "{record}");
        for field in ["reads", "writes"] {
            let attempts = record[field].as_array().unwrap();
            assert_eq!(attempts.len(), 2);
            assert!(
                attempts
                    .iter()
                    .all(|value| matches!(value.as_i64(), Some(1 | 13))),
                "{record}"
            );
        }
        assert_eq!(record["allowed_read"], 0);
        assert_eq!(record["allowed_write"], 0);
        assert_eq!(record["disk_access"][0]["opened"], false);
        assert_eq!(record["disk_access"][1]["opened"], true);
    }
}
