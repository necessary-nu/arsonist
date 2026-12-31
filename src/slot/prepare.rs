//! Host-side runner resolution for one boot: static env, `env_files`,
//! optional `prepare` hook (stdin/stdout JSON), and command selection.

use std::{
    fs,
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::{
    config::{Config, Slot},
    images::Version,
};

const PREPARE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRunner {
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Serialize)]
struct PrepareInput<'a> {
    slot: &'a str,
    pool: &'a str,
    host: &'a str,
    hostname: &'a str,
    image: &'a str,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareOutput {
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    env: IndexMap<String, String>,
}

// [spec:ars:req:runtime.slots+1]
// [spec:ars:req:runtime.slots.prepare]
pub fn resolve(
    config: &Config,
    slot: &Slot,
    image: &Version,
    hostname: &str,
) -> Result<ResolvedRunner> {
    let pool = config.pool(slot);
    let host = crate::vm::host_name();
    let mut env = image.meta.env.clone();
    env.push(("ARSONIST_HOST".into(), host.clone()));
    env.push(("ARSONIST_SLOT".into(), slot.name.clone()));
    env.push(("ARSONIST_POOL".into(), pool.name.clone()));
    env.push(("ARSONIST_HOSTNAME".into(), hostname.into()));
    env.extend(
        config
            .runner
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    env.extend(pool.env.iter().map(|(k, v)| (k.clone(), v.clone())));

    for (name, path) in config.runner.env_files.iter().chain(&pool.env_files) {
        let value = fs::read_to_string(path)
            .with_context(|| format!("reading {name} from {}", path.display()))?;
        let value = value.trim();
        if value.is_empty() {
            bail!("{} ({name}) is empty", path.display());
        }
        env.push((name.clone(), value.into()));
    }

    let prepare = config.pool_prepare(pool);
    let hook = if prepare.is_empty() {
        PrepareOutput::default()
    } else {
        let input = PrepareInput {
            slot: &slot.name,
            pool: &pool.name,
            host: &host,
            hostname,
            image: &image.meta.image,
        };
        run_hook(prepare, &input, PREPARE_TIMEOUT)?
    };
    env.extend(hook.env);

    let command = if let Some(command) = hook.command {
        if command.is_empty() || command[0].is_empty() {
            bail!("prepare hook returned an empty command");
        }
        command
    } else {
        let configured = config.pool_command(pool);
        if !configured.is_empty() {
            configured.to_vec()
        } else {
            image
                .meta
                .entrypoint
                .iter()
                .chain(&image.meta.cmd)
                .cloned()
                .collect()
        }
    };
    if command.is_empty() {
        bail!(
            "{}: no runner command configured and {} has no ENTRYPOINT or CMD",
            slot.name,
            image.meta.image
        );
    }
    Ok(ResolvedRunner { command, env })
}

// [spec:ars:req:runtime.slots.prepare]
fn run_hook(argv: &[String], input: &PrepareInput<'_>, timeout: Duration) -> Result<PrepareOutput> {
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting prepare hook {:?}", argv[0]))?;

    let payload = serde_json::to_vec(input)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&payload);
    });
    let mut stdout = child.stdout.take().expect("piped stdout");
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let mut stderr = child.stderr.take().expect("piped stderr");
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            let _ = out_reader.join();
            let _ = err_reader.join();
            bail!(
                "prepare hook {:?} timed out after {}s",
                argv[0],
                timeout.as_secs()
            );
        }
        thread::sleep(Duration::from_millis(10));
    };
    let _ = writer.join();
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    if !status.success() {
        let detail = String::from_utf8_lossy(&stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            bail!("prepare hook {:?} exited {status}", argv[0]);
        }
        bail!("prepare hook {:?} exited {status}: {detail}", argv[0]);
    }
    serde_json::from_slice(&stdout).context("parsing prepare hook stdout JSON")
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::path::{Path, PathBuf};

    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::images::Meta;

    #[cfg(unix)]
    fn image() -> Version {
        Version {
            dir: PathBuf::from("/tmp"),
            meta: Meta {
                image: "registry.example/app@sha256:abc".into(),
                env: vec![
                    ("ORDER".into(), "image".into()),
                    ("FROM_IMAGE".into(), "1".into()),
                ],
                entrypoint: vec!["/bin/oci".into()],
                cmd: vec!["--default".into()],
                ..Default::default()
            },
        }
    }

    // [spec:ars:req:runtime.slots+1/test]
    // [spec:ars:req:runtime.slots.prepare/test]
    #[cfg(unix)]
    #[test]
    fn resolve_orders_env_files_and_hook_overrides() {
        let dir = std::env::temp_dir().join(format!("arsonist-prepare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let token = dir.join("token");
        fs::write(&token, "  secret-from-file \n").unwrap();
        let hook = dir.join("hook.sh");
        fs::write(
            &hook,
            "#!/bin/sh\ncat > \"$1\"\nprintf '{\"command\":[\"/bin/jit\",\"--run\"],\"env\":{\"ORDER\":\"hook\",\"JIT\":\"yes\"}}\\n'\n",
        )
        .unwrap();
        let seen = dir.join("seen.json");
        let config = Config::parse(
            &format!(
                r#"
[runner]
command = ["/bin/default"]
env = {{ ORDER = "runner" }}
env_files = {{ TOKEN = "{token}", ORDER = "{token}" }}
prepare = ["/bin/sh", "{hook}", "{seen}"]

[pools.one]
image = "registry.example/app"
count = 1
memory = "1G"
env = {{ ORDER = "pool" }}

[pools.two]
image = "registry.example/app"
count = 1
memory = "1G"
prepare = []
"#,
                token = token.display(),
                hook = hook.display(),
                seen = seen.display(),
            ),
            Path::new("c.toml"),
            2,
        )
        .unwrap();

        let resolved = resolve(&config, &config.slots[0], &image(), "edwin-one-1").unwrap();
        assert_eq!(resolved.command, ["/bin/jit", "--run"]);
        let order: Vec<&str> = resolved
            .env
            .iter()
            .filter(|(k, _)| k == "ORDER")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            order,
            ["image", "runner", "pool", "secret-from-file", "hook"]
        );
        assert!(
            resolved
                .env
                .contains(&("TOKEN".into(), "secret-from-file".into()))
        );
        assert!(resolved.env.contains(&("JIT".into(), "yes".into())));
        assert!(
            resolved
                .env
                .contains(&("ARSONIST_SLOT".into(), "one-1".into()))
        );
        assert!(
            resolved
                .env
                .contains(&("ARSONIST_POOL".into(), "one".into()))
        );
        assert!(
            resolved
                .env
                .contains(&("ARSONIST_HOSTNAME".into(), "edwin-one-1".into()))
        );

        let input: serde_json::Value = serde_json::from_slice(&fs::read(&seen).unwrap()).unwrap();
        assert_eq!(input["slot"], "one-1");
        assert_eq!(input["pool"], "one");
        assert_eq!(input["hostname"], "edwin-one-1");
        assert_eq!(input["image"], "registry.example/app@sha256:abc");

        let second = resolve(&config, &config.slots[1], &image(), "edwin-two-1").unwrap();
        assert_eq!(second.command, ["/bin/default"]);
        assert!(!second.env.iter().any(|(k, _)| k == "JIT"));

        fs::write(&token, "   \n").unwrap();
        assert!(resolve(&config, &config.slots[1], &image(), "edwin-two-1").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:runtime.slots.prepare/test]
    #[cfg(unix)]
    #[test]
    fn prepare_hook_rejects_errors_bad_json_and_timeouts() {
        let input = PrepareInput {
            slot: "s-1",
            pool: "s",
            host: "h",
            hostname: "h-s-1",
            image: "img@sha256:0",
        };
        let bad_exit = run_hook(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "echo boom >&2; exit 2".into(),
            ],
            &input,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(format!("{bad_exit:#}").contains("boom"));

        let unknown = run_hook(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "printf '{\"extra\":true}\\n'".into(),
            ],
            &input,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(format!("{unknown:#}").contains("unknown field"));

        let timeout = run_hook(
            &["/bin/sleep".into(), "5".into()],
            &input,
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(format!("{timeout:#}").contains("timed out"));
    }
}
