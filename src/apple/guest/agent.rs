use std::{
    collections::BTreeMap,
    fs,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    sys::signal::{Signal, kill, killpg},
    unistd::{Pid, User},
};

use super::{Job, hooks::Ready};

const MANAGED: [&str; 4] = [
    "--config=/dev/null",
    "--spawn=1",
    "--disconnect-after-job",
    "--reflect-exit-status",
];

pub(super) enum Event {
    Pending,
    Ready,
    Exited(ExitStatus),
}

pub(super) struct Agent {
    child: Child,
    hook: Ready,
    ready: bool,
    draining: bool,
    reaped: bool,
}

impl Agent {
    pub fn start(job: Job, executable: &Path) -> Result<Self> {
        validate(&job)?;
        let uid = nix::unistd::getuid();
        ensure!(
            !uid.is_root() && uid == nix::unistd::geteuid(),
            "agent requires an unprivileged guest user"
        );
        let user = User::from_uid(uid)?.context("guest user does not exist")?;
        let mut env = BTreeMap::from([
            (
                "PATH".into(),
                "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
            ),
            (
                "HOME".into(),
                user.dir.to_str().context("non-UTF8 guest home")?.into(),
            ),
            ("USER".into(), user.name.clone()),
            ("LOGNAME".into(), user.name),
            ("HOSTNAME".into(), job.hostname),
        ]);
        env.extend(job.env);
        let program = find_agent(env.get("PATH").context("guest PATH is missing")?)?;
        let hook = Ready::new(executable)?;
        let mut command = Command::new(program);
        // Put managed flags first so an incomplete user option cannot consume them as its value.
        command
            .arg("start")
            .args(MANAGED)
            .env_clear()
            .envs(env)
            .current_dir(user.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .process_group(0);
        hook.configure(&mut command);
        command.args(&job.agent[2..job.agent.len() - MANAGED.len()]);
        let child = crate::signals::unblocked(&mut command)
            .spawn()
            .context("starting Buildkite agent")?;
        Ok(Self {
            child,
            hook,
            ready: false,
            draining: false,
            reaped: false,
        })
    }

    pub fn poll(&mut self) -> Result<Event> {
        if !self.ready && self.hook.poll()? {
            self.ready = true;
            return Ok(Event::Ready);
        }
        if let Some(status) = self.child.try_wait()? {
            self.reaped = true;
            return Ok(Event::Exited(status));
        }
        Ok(Event::Pending)
    }

    pub fn drain(&mut self) -> Result<()> {
        if !self.draining && !self.reaped {
            match kill(Pid::from_raw(self.child.id().try_into()?), Signal::SIGTERM) {
                Ok(()) | Err(Errno::ESRCH) => self.draining = true,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if !self.reaped {
            // The unreaped owned child pins this PID; it was made the leader of its own group.
            let _ = killpg(Pid::from_raw(self.child.id() as i32), Signal::SIGKILL);
            let _ = self.child.wait();
        }
    }
}

fn find_agent(path: &str) -> Result<PathBuf> {
    path.split(':')
        .filter(|p| Path::new(p).is_absolute())
        .map(|p| Path::new(p).join("buildkite-agent"))
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
        .context("buildkite-agent is not executable on the guest PATH")
}

fn validate(job: &Job) -> Result<()> {
    ensure!(
        job.agent.len() >= 6
            && job.agent[0] == "buildkite-agent"
            && job.agent[1] == "start"
            && job.agent[job.agent.len() - 4..]
                .iter()
                .map(String::as_str)
                .eq(MANAGED),
        "missing managed one-job arguments"
    );
    for argument in &job.agent[2..job.agent.len() - 4] {
        let flag = argument.split('=').next().unwrap();
        ensure!(
            !argument.contains('\0')
                && flag != "--"
                && !flag.starts_with("-c")
                && flag != "--config"
                && !flag.starts_with("--spawn")
                && !flag.starts_with("--disconnect")
                && flag != "--reflect-exit-status"
                && flag != "--additional-hooks-paths",
            "agent argument overrides managed operation"
        );
    }
    for (key, value) in &job.env {
        ensure!(
            !key.is_empty() && !key.contains(['=', '\0']) && !value.contains('\0'),
            "invalid guest environment"
        );
        ensure!(
            !key.starts_with("ARSONIST_BOOTSTRAP_")
                && !key.starts_with("BUILDKITE_AGENT_SPAWN")
                && !key.starts_with("BUILDKITE_AGENT_DISCONNECT")
                && key != "BUILDKITE_AGENT_CONFIG"
                && key != "BUILDKITE_ADDITIONAL_HOOKS_PATHS",
            "guest environment overrides managed operation"
        );
    }
    Ok(())
}
