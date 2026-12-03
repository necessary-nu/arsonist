use super::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

const BOOT: &str = "8AC72D38-E3E9-477A-A116-33D4B701CC5B";
const NEXT: &str = "8AC72D38-E3E9-477A-A116-33D4B701CC5C";

fn policy() -> Policy {
    Policy {
        version: 1,
        configured_boot: BOOT.into(),
        os_build: "26B123".into(),
    }
}

#[test]
fn policy_requires_restart_and_matching_os() {
    let mut policy = policy();
    assert!(policy.check(BOOT, "26B123").is_err());
    policy.check(NEXT, "26B123").unwrap();
    assert!(policy.check(NEXT, "26C111").is_err());
    assert!(policy.check("", "26B123").is_err());
    policy.configured_boot = "not-a-boot".into();
    assert!(policy.check(NEXT, "26B123").is_err());
    policy.configured_boot = BOOT.into();
    policy.version = 2;
    assert!(policy.check(NEXT, "26B123").is_err());
}

#[test]
fn disabled_reports_require_an_exact_complete_entry() {
    for value in ["disabled", "true"] {
        require_disabled(
            &format!("\n disabled services = {{\n \"{SERVICE}\" => {value}\n }}\n"),
            SERVICE,
        )
        .unwrap();
    }
    for text in [
        String::new(),
        "disabled services = {\n}".into(),
        format!("disabled services = {{\n\"{SERVICE}\" => enabled\n}}"),
        format!("disabled services = {{\n\"{SERVICE}\" => false\n}}"),
        format!("disabled services = {{\n\"{SERVICE}.other\" => disabled\n}}"),
        format!("disabled services = {{\n\"{SERVICE}\" => disabled"),
        format!("disabled services = {{\n\"{SERVICE}\" => disabled\n}}\nextra"),
        format!("disabled services = {{\n\"{SERVICE}\" => disabled\n\"{SERVICE}\" => disabled\n}}"),
        format!("disabled services = {{\n\"{SERVICE}\" => unknown\n}}"),
        format!("disabled services = {{\n{SERVICE} => disabled\n}}"),
    ] {
        assert!(require_disabled(&text, SERVICE).is_err(), "accepted {text}");
    }
}

#[test]
fn policy_records_reject_redirects_and_shared_state() {
    let uid = nix::unistd::getuid().as_raw();
    assert_ne!(uid, 0);
    let root = nix::unistd::mkdtemp("/private/tmp/arsonist-network-policy-XXXXXX").unwrap();
    let path = root.join("policy");
    let directory = record::open(&path, true, uid).unwrap();
    assert!(record::read(&directory, uid).unwrap().is_none());
    record::write(&directory, &policy(), uid).unwrap();
    record::read(&directory, uid)
        .unwrap()
        .unwrap()
        .check(NEXT, "26B123")
        .unwrap();
    assert!(record::read(&directory, uid + 1).is_err());
    let name = path.join("network-policy.json");
    fs::set_permissions(&name, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(record::read(&directory, uid).is_err());
    fs::set_permissions(&name, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&name, root.join("linked")).unwrap();
    assert!(record::read(&directory, uid).is_err());
    fs::remove_file(root.join("linked")).unwrap();
    fs::rename(&name, root.join("outside")).unwrap();
    symlink(root.join("outside"), &name).unwrap();
    assert!(record::read(&directory, uid).is_err());
    assert!(record::write(&directory, &policy(), uid).is_err());
    fs::remove_file(&name).unwrap();
    fs::write(&name, vec![b'x'; 4097]).unwrap();
    fs::set_permissions(&name, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(record::read(&directory, uid).is_err());
    fs::write(
        &name,
        br#"{"version":1,"configured_boot":"x","os_build":"x","extra":true}"#,
    )
    .unwrap();
    assert!(record::read(&directory, uid).is_err());
    symlink(&path, root.join("redirect")).unwrap();
    assert!(record::open(&root.join("redirect"), false, uid).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(record::open(&path, false, uid).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn host_setup_refuses_unprivileged_mutation() {
    assert!(!nix::unistd::getuid().is_root());
    configure(true).unwrap();
    let error = configure(false).unwrap_err();
    assert!(error.to_string().contains("administrator host setup"));
}

#[test]
fn disabling_a_service_does_not_unload_it() {
    let uid = nix::unistd::getuid();
    assert!(!uid.is_root() && uid == nix::unistd::geteuid());
    let root = nix::unistd::mkdtemp("/private/tmp/arsonist-network-service-XXXXXX").unwrap();
    let label = format!(
        "nu.necessary.arsonist.test.{}",
        root.file_name().unwrap().to_str().unwrap()
    );
    let domain = format!("user/{uid}");
    let target = format!("{domain}/{label}");
    let path = root.join("service.plist");
    let job = launchd::Job {
        label: label.clone(),
        plist: serde_json::json!({"Label": label, "ProgramArguments": ["/usr/bin/true"], "RunAtLoad": false, "LimitLoadToSessionType": "Background"}),
    };
    launchd::write_job(&job, &path).unwrap();
    struct Cleanup(String, std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = Cmd::new("/bin/launchctl").args(["bootout", &self.0]).run();
            let _ = Cmd::new("/bin/launchctl").args(["enable", &self.0]).run();
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let _cleanup = Cleanup(target.clone(), root);
    Cmd::new("/bin/launchctl")
        .args(["bootstrap", &domain])
        .arg(&path)
        .run()
        .unwrap();
    Cmd::new("/bin/launchctl")
        .args(["disable", &target])
        .run()
        .unwrap();
    let report = || {
        Cmd::new("/bin/launchctl")
            .args(["print-disabled", &domain])
            .run()
            .unwrap()
            .stdout
    };
    require_disabled(&report(), &label).unwrap();
    assert!(launchd::loaded(&target).unwrap());
    Cmd::new("/bin/launchctl")
        .args(["bootout", &target])
        .run()
        .unwrap();
    assert!(!launchd::loaded(&target).unwrap());
    assert!(
        !Cmd::new("/bin/launchctl")
            .args(["bootstrap", &domain])
            .arg(&path)
            .succeeds()
    );
    Cmd::new("/bin/launchctl")
        .args(["enable", &target])
        .run()
        .unwrap();
    assert!(require_disabled(&report(), &label).is_err());
}
