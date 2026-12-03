use super::{emit, harness::Options};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Job {
    directory: PathBuf,
    target: String,
    loaded: bool,
}

impl Job {
    fn unload(&mut self) -> Result<()> {
        let removal = Command::new("/bin/launchctl")
            .args(["bootout", &self.target])
            .output()?;
        let output = Command::new("/bin/launchctl")
            .args(["print", &self.target])
            .output()?;
        ensure!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("Could not find service"),
            "could not confirm removal of {}: {}",
            self.target,
            String::from_utf8_lossy(&removal.stderr)
        );
        self.loaded = false;
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.loaded
            && let Err(error) = self.unload()
        {
            eprintln!(
                "{error:#}; job files retained at {}",
                self.directory.display()
            );
        }
        if !self.loaded {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
}

fn write_plist(path: &Path, value: &Value) -> Result<()> {
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-convert", "xml1", "-o"])
        .arg(path)
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = serde_json::to_writer(child.stdin.take().context("missing plutil stdin")?, value);
    let output = child.wait_with_output()?;
    result?;
    ensure!(
        output.status.success(),
        "invalid launchd plist: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn launch_arguments(executable: &Path, arguments: &[String], result: &Path) -> Vec<String> {
    let mut command = vec![
        executable.to_string_lossy().into_owned(),
        "run".into(),
        arguments[0].clone(),
    ];
    let mut options = arguments.iter().skip(1);
    while let Some(flag) = options.next() {
        if flag == "--output" {
            options.next();
        } else {
            command.push(flag.clone());
            if !matches!(
                flag.as_str(),
                "--inherit-canary" | "--expect-residue-denied"
            ) && let Some(value) = options.next()
            {
                command.push(value.clone());
            }
        }
    }
    command.extend(["--output".into(), result.to_string_lossy().into_owned()]);
    command
}

fn completed_result(job: &Job, timeout: Duration) -> Result<(Value, i32)> {
    let started = Instant::now();
    loop {
        let status = Command::new("/bin/launchctl")
            .args(["print", &job.target])
            .output()?;
        ensure!(status.status.success(), "launchd lost the probe job");
        let status = String::from_utf8_lossy(&status.stdout);
        if status
            .lines()
            .any(|line| line.trim() == "state = not running")
            && let Some(exit_status) = status
                .lines()
                .find_map(|line| line.trim().strip_prefix("last exit code = "))
        {
            let result = fs::read(job.directory.join("result.json"))
                .context("launchd probe exited without a result")?;
            return Ok((serde_json::from_slice(&result)?, exit_status.parse()?));
        }
        ensure!(started.elapsed() < timeout, "launchd probe timed out");
        thread::sleep(Duration::from_millis(200));
    }
}

pub(super) fn run(arguments: Vec<String>) -> Result<()> {
    let options = Options::parse(arguments.clone())?;
    // SAFETY: Read-only identity query. native::run has already refused root and setuid execution.
    let uid = unsafe { libc::getuid() };
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let label = format!("nu.necessary.arsonist.probe.{}.{nonce}", std::process::id());
    let domain = format!("user/{uid}");
    let parent = std::env::current_dir()?.join("target/crabapple-probes");
    fs::create_dir_all(&parent)?;
    let directory = parent.join(&label);
    fs::create_dir(&directory)?;
    let mut job = Job {
        directory,
        target: format!("{domain}/{label}"),
        loaded: false,
    };
    let plist = job.directory.join("job.plist");
    let config = json!({
        "Label": label,
        "ProgramArguments": launch_arguments(&std::env::current_exe()?, &arguments, &job.directory.join("result.json")),
        "WorkingDirectory": std::env::current_dir()?,
        "StandardOutPath": job.directory.join("stdout.log"),
        "StandardErrorPath": job.directory.join("stderr.log"),
        "LimitLoadToSessionType": "Background", "ProcessType": "Background",
        "RunAtLoad": true, "KeepAlive": false, "AbandonProcessGroup": false,
    });
    write_plist(&plist, &config)?;
    // A failed bootstrap can still register the label; always attempt removal of our unique job.
    job.loaded = true;
    let bootstrap = Command::new("/bin/launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist)
        .output()?;
    if !bootstrap.status.success() {
        bail!(
            "user-domain bootstrap failed: {}",
            String::from_utf8_lossy(&bootstrap.stderr)
        );
    }
    emit(json!({"event": "service_loaded", "target": job.target, "uid": uid}))?;
    let outcome = completed_result(&job, Duration::from_secs(options.seconds + 75));
    let stderr = fs::read_to_string(job.directory.join("stderr.log")).unwrap_or_default();
    let unload = job.unload();
    let (mut result, status) = outcome.with_context(|| format!("probe stderr: {stderr}"))?;
    unload?;
    let supervisor = &result["supervisor"];
    let valid_identity = supervisor["uid"] == uid
        && supervisor["euid"] == uid
        && supervisor["parent_pid"] == 1
        && supervisor["launchd_service"] == label;
    let passed = result["passed"] == true && status == 0 && valid_identity;
    result["service"] = json!({"target": job.target, "exit_code": status, "identity_verified": valid_identity, "unloaded": true});
    result["passed"] = json!(passed);
    if !valid_identity {
        result["failures"]
            .as_array_mut()
            .context("missing failure list")?
            .push(json!("unexpected launchd supervisor identity"));
    }
    if status != 0 {
        result["failures"]
            .as_array_mut()
            .context("missing failure list")?
            .push(json!("launchd reported a nonzero exit"));
    }
    if let Some(parent) = options
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut output = fs::File::create(&options.output)?;
    serde_json::to_writer_pretty(&mut output, &result)?;
    writeln!(output)?;
    emit(
        json!({"result": options.output, "passed": passed, "service": result["service"], "failures": result["failures"]}),
    )?;
    ensure!(passed, "launchd confinement probe failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Output;

    #[test]
    fn job_arguments_preserve_literal_paths_and_replace_output() {
        let arguments = vec![
            "/tmp/worker & <one>".into(),
            "--output".into(),
            "old.json".into(),
            "--inherit-canary".into(),
            "--residue-path".into(),
            "--output".into(),
            "--expect-residue-denied".into(),
            "--output".into(),
            "last.json".into(),
        ];
        let command = launch_arguments(
            Path::new("/tmp/probe's binary"),
            &arguments,
            Path::new("/tmp/result.json"),
        );
        assert_eq!(
            command,
            [
                "/tmp/probe's binary",
                "run",
                "/tmp/worker & <one>",
                "--inherit-canary",
                "--residue-path",
                "--output",
                "--expect-residue-denied",
                "--output",
                "/tmp/result.json"
            ]
        );
        let directory =
            std::env::temp_dir().join(format!("crabapple-plist-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let guard = Job {
            directory,
            target: String::new(),
            loaded: false,
        };
        let path = guard.directory.join("test.plist");
        write_plist(&path, &json!({"ProgramArguments": command})).unwrap();
        let Output { status, stdout, .. } = Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(status.success());
        let parsed: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(parsed["ProgramArguments"], json!(command));
        assert!(parsed.get("UserName").is_none());
    }
}
