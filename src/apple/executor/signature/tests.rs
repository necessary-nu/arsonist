use std::{
    fs,
    io::{Seek, SeekFrom, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use super::*;

const REQUIRED: &str = "<key>com.apple.security.app-sandbox</key><true/><key>com.apple.security.virtualization</key><true/>";
const IDENTIFIER: &str = "nu.necessary.arsonist.crabapple";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(binary: &str) -> Self {
        let uid = nix::unistd::getuid();
        assert!(!uid.is_root() && uid == nix::unistd::geteuid());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "arsonist-signature-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let bundle = root.join("Crabapple.app");
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        assert!(
            Command::new("/usr/bin/lipo")
                .args([binary, "-thin", "arm64e", "-output"])
                .arg(bundle.join("Contents/MacOS/crabapple"))
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            bundle.join("Contents/Info.plist"),
            include_str!("../../../../crates/crabapple/bundle/Info.plist"),
        )
        .unwrap();
        Self(root)
    }

    fn executable(&self) -> PathBuf {
        self.0.join("Crabapple.app/Contents/MacOS/crabapple")
    }

    fn sign(&self, entitlements: &str, runtime: bool, identifier: &str) {
        let path = self.0.join("entitlements.plist");
        fs::write(
            &path,
            format!(
                "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>{entitlements}</dict></plist>"
            ),
        )
        .unwrap();
        let mut command = Command::new("/usr/bin/codesign");
        command.args(["--force", "--sign", "-", "--identifier", identifier]);
        if runtime {
            command.args(["--options", "runtime"]);
        } else {
            command.args(["--options", "0"]);
        }
        let result = command
            .arg("--entitlements")
            .arg(path)
            .arg(self.0.join("Crabapple.app"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("signature fixture cleanup failed: {error}");
            assert!(std::thread::panicking(), "{error}");
        }
    }
}

#[test]
fn missing_or_extra_grants_refuse_launch() {
    let fixture = Fixture::new("/bin/sleep");
    for (entitlements, error) in [
        (
            "<key>com.apple.security.virtualization</key><true/>".to_owned(),
            "unapproved entitlements",
        ),
        (
            REQUIRED.replace("app-sandbox</key><true/>", "app-sandbox</key><false/>"),
            "requires entitlement",
        ),
        (
            REQUIRED.replace(
                "virtualization</key><true/>",
                "virtualization</key><string>yes</string>",
            ),
            "invalid signing field",
        ),
        (
            format!("{REQUIRED}<key>com.apple.security.network.client</key><true/>"),
            "unapproved entitlements",
        ),
        (
            format!("{REQUIRED}<key>com.apple.security.cs.disable-library-validation</key><true/>"),
            "unapproved entitlements",
        ),
    ] {
        fixture.sign(&entitlements, true, IDENTIFIER);
        let result = Signature::inspect(&fixture.executable())
            .err()
            .expect("grants must be rejected");
        assert!(format!("{result:#}").contains(error), "{result:#}");
    }
    fixture.sign(REQUIRED, true, IDENTIFIER);
    Signature::inspect(&fixture.executable()).unwrap();
}

#[test]
fn signature_requires_runtime_identity_and_unchanged_code() {
    let fixture = Fixture::new("/bin/sleep");
    assert!(
        Command::new("/usr/bin/codesign")
            .arg("--remove-signature")
            .arg(fixture.executable())
            .status()
            .unwrap()
            .success()
    );
    assert!(Signature::inspect(&fixture.executable()).is_err());
    fixture.sign(REQUIRED, false, IDENTIFIER);
    let error = Signature::inspect(&fixture.executable()).err().unwrap();
    assert!(error.to_string().contains("hardened runtime"), "{error:#}");
    fixture.sign(REQUIRED, true, "example.unapproved");
    let error = Signature::inspect(&fixture.executable()).err().unwrap();
    assert!(
        error.to_string().contains("signing identifier"),
        "{error:#}"
    );
    fixture.sign(REQUIRED, true, IDENTIFIER);
    Signature::inspect(&fixture.executable()).unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(fixture.executable())
        .unwrap();
    file.seek(SeekFrom::Start(4096)).unwrap();
    file.write_all(&[0xAA; 16]).unwrap();
    drop(file);
    assert!(Signature::inspect(&fixture.executable()).is_err());
}

#[test]
fn running_process_requires_pinned_code_and_slot_uid() {
    let fixture = Fixture::new("/bin/sleep");
    fixture.sign(REQUIRED, true, IDENTIFIER);
    let signature = Signature::inspect(&fixture.executable()).unwrap();
    let replacement = Fixture::new("/bin/cat");
    replacement.sign(REQUIRED, true, IDENTIFIER);
    let different_code = Signature::inspect(&replacement.executable()).unwrap();
    let mut child = Command::new(fixture.executable())
        .arg("30")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let uid = nix::unistd::getuid().as_raw();
    let valid = signature.check_process(&child, uid);
    let wrong_uid = signature.check_process(&child, uid + 1);
    let wrong_code = different_code.check_process(&child, uid);
    let _ = child.kill();
    child.wait().unwrap();
    valid.unwrap();
    assert!(wrong_uid.is_err());
    assert!(wrong_code.is_err());
}
