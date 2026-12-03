use super::*;

const FAILURE_ROOT: &str = "ARSONIST_FAILURE_CHILD_ROOT";

fn fail_live_boot(root: &Path) -> Result<()> {
    let mut config = config(root)?;
    config.pools[0].env.extend([
        ("FIXTURE_AUTO_COMPLETE".into(), "no".into()),
        ("FIXTURE_CACHE_STAGE".into(), "write".into()),
    ]);
    let mut boot = AppleRuntime
        .prepare(&config, &config.slots[0])?
        .context("no image")?;
    boot.start()?;
    let deadline = Instant::now() + Duration::from_secs(240);
    while !root.join("terminate-executor").exists() {
        ensure!(boot.poll()?.is_none(), "guest ended before fault injection");
        ensure!(Instant::now() < deadline, "parent did not inject the fault");
        std::thread::sleep(Duration::from_millis(5));
    }
    let children = Command::new("/usr/bin/pgrep")
        .args(["-P", &std::process::id().to_string(), "-x", "crabapple"])
        .output()?;
    ensure!(children.status.success(), "executor child was not found");
    let children = String::from_utf8(children.stdout)?;
    let pids: Vec<i32> = children
        .split_whitespace()
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    ensure!(pids.len() == 1, "executor child identity is ambiguous");
    // Polling is suspended here; the owned child cannot be reaped and its PID reused before kill.
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pids[0]),
        nix::sys::signal::Signal::SIGKILL,
    )?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if boot.poll().is_err() {
            break;
        }
        ensure!(Instant::now() < deadline, "executor death was not detected");
        std::thread::sleep(Duration::from_millis(5));
    }
    ensure!(
        boot.dispose().is_err(),
        "executor death was accepted as VM termination proof"
    );
    ensure!(
        binding(root)?["state"] == "owned",
        "failed executor acquired a cleanup checkpoint"
    );
    fs::write(root.join("executor-failure-observed"), b"quarantined")?;
    Ok(())
}

#[test]
fn lost_supervisors_and_executors_keep_quarantine() -> Result<()> {
    if let Some(root) = std::env::var_os(FAILURE_ROOT) {
        return fail_live_boot(Path::new(&root));
    }
    let source = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_GUEST_IMAGE")
            .context("guest fixture image is required")?,
    );
    let originals =
        ["disk.img", "nvram.bin"].map(|name| apple_fixture::fingerprint(&source.join(name)));
    for mode in ["supervisor", "executor"] {
        let root = nix::unistd::mkdtemp("/private/tmp/arsonist-quarantine-vm-XXXXXX")?;
        let config = config(&root)?;
        fs::write(&config.buildkite.token_file, b"synthetic-ci-token")?;
        apple_fixture::publish(&config, &source)?;
        let log = root.join("supervisor.log");
        let mut supervisor = Supervisor(
            Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "recovery_failure::lost_supervisors_and_executors_keep_quarantine",
                    "--nocapture",
                ])
                .env(FAILURE_ROOT, &root)
                .stdout(fs::File::create(root.join("test.log"))?)
                .stderr(fs::File::create(&log)?)
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(240);
        loop {
            let output = fs::read_to_string(&log)?;
            if output.contains(": guest agent ready") {
                break;
            }
            ensure!(
                supervisor.0.try_wait()?.is_none(),
                "supervisor exited before readiness: {output}"
            );
            ensure!(
                Instant::now() < deadline,
                "guest readiness timed out: {output}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let original = binding(&root)?;
        let private = directory(&original)?;
        let cache_inode = fs::metadata(private.join("cache.img"))?.ino();
        ensure!(
            original["state"] == "owned",
            "guest was not active at fault injection"
        );
        if mode == "supervisor" {
            supervisor.0.kill()?;
            ensure!(!supervisor.0.wait()?.success(), "supervisor was not killed");
        } else {
            fs::write(root.join("terminate-executor"), b"requested")?;
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(status) = supervisor.0.try_wait()? {
                    ensure!(
                        status.success(),
                        "executor-failure observation failed: {}",
                        fs::read_to_string(&log)?
                    );
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "executor-failure fixture did not finish"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            ensure!(
                root.join("executor-failure-observed").exists(),
                "missing executor-failure observation"
            );
        }
        for _ in 0..3 {
            let error = AppleRuntime
                .prepare(&config, &config.slots[0])
                .err()
                .context("an unproven boot was reused")?;
            ensure!(
                error.to_string().contains("termination is unproven"),
                "wrong quarantine reason: {error:#}"
            );
            ensure!(
                binding(&root)? == original && private.exists(),
                "quarantined state changed"
            );
            ensure!(
                fs::metadata(private.join("cache.img"))?.ino() == cache_inode,
                "quarantined cache moved"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        eprintln!(
            "{mode} failure retained quarantine: {} (private boot {})",
            root.display(),
            private.display()
        );
    }
    for (name, before) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
        ensure!(
            apple_fixture::fingerprint(&source.join(name)) == before,
            "source image changed"
        );
    }
    Ok(())
}
