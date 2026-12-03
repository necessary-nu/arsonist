use super::{fingerprint, fixture};
use std::{fs, path::PathBuf, time::Duration};

use arsonist::apple::{executor::Executor, image, link::Link};
use crabapple::protocol::{Action, State};

#[test]
fn network_admission_matches_actual_nat_access() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    if let Some(status) = super::apple_confinement::seed_environment() {
        assert!(status.success());
        return;
    }
    let executable = PathBuf::from(std::env::var_os("CRABAPPLE_EXECUTABLE").unwrap());
    let source = PathBuf::from(std::env::var_os("CRABAPPLE_TEST_IMAGE").unwrap());
    let originals = ["disk.img", "nvram.bin"].map(|name| fingerprint(&source.join(name)));
    let (config, _) = fixture(&source, &executable, uid.as_raw());
    let boot = image::prepare(&config, &config.slots[0]).unwrap().unwrap();
    let private =
        ["disk.img", "nvram.bin"].map(|name| fingerprint(&boot.launch.directory.join(name)));
    fs::write(boot.launch.directory.join("require-network-denial"), []).unwrap();
    let (_link, worker) = Link::new(config.network.subnet.slot(0).unwrap()).unwrap();
    let result = Executor::spawn(&boot.executable, &boot.launch, worker, boot.uid);
    let report: serde_json::Value = serde_json::from_slice(
        &fs::read(boot.launch.directory.join("confinement-network.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report["file_handle"]["started"], true);
    let independent = report["nat"]["started"] == true;
    match (result, independent) {
        (Err(error), true) => assert!(
            format!("{error:#}").contains("independent VM networking was not denied"),
            "{error:#}"
        ),
        (Ok(mut executor), false) => {
            executor.command(Action::Stop).unwrap();
            executor
                .wait_for(State::Stopped, Duration::from_secs(40))
                .unwrap();
            assert!(executor.finish(Duration::from_secs(40)).unwrap().success());
        }
        (Err(error), false) => panic!("a different admission failure occurred: {error:#}"),
        (Ok(_), true) => panic!("executor admitted a guest despite independent NAT startup"),
    }
    for (index, name) in ["disk.img", "nvram.bin"].into_iter().enumerate() {
        assert_eq!(fingerprint(&source.join(name)), originals[index]);
        assert_eq!(
            fingerprint(&boot.launch.directory.join(name)),
            private[index]
        );
    }
    eprintln!(
        "network admission observed independent NAT startup={independent}; guest was never started"
    );
    boot.discard().unwrap();
    assert!(!boot.executable.exists());
    assert!(!boot.launch.directory.ancestors().nth(3).unwrap().exists());
    fs::remove_dir_all(config.state_dir).unwrap();
}
