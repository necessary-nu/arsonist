//! Host-mediated interactive PTY exec into running stack microVMs over the
//! boot-private vsock transport, gated by `[stacks.grants.<stack>] allow_exec`
//! and audited to the host journal.

#[cfg(target_os = "linux")]
use std::io::{self, Read};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::thread;
#[cfg(unix)]
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
};

#[cfg(unix)]
use anyhow::Context;
#[cfg(target_os = "linux")]
use anyhow::bail;
use anyhow::{Result, ensure};

use crate::config::Config;
use crate::info;
#[cfg(any(target_os = "linux", all(test, unix)))]
use crate::protocol::EXEC_VSOCK_PORT;
#[cfg(target_os = "linux")]
use crate::protocol::{ExecStart, ExecWireFrame, read_exec_frame, write_exec_frame};
#[cfg(target_os = "linux")]
use crate::slot;
#[cfg(target_os = "linux")]
use crate::stack::supervisor::{RunningRecord, jail_base};
#[cfg(target_os = "linux")]
use crate::stack::{Assignments, Slot, StacksLock, registration, slot_unit_key};
#[cfg(target_os = "linux")]
use crate::vm::jail;

/// Structured audit metadata emitted at the start and end of every exec session.
// [spec:ars:req:stack.exec.grant+1]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecAudit {
    pub caller: String,
    pub stack: String,
    pub unit: String,
    pub command: Vec<String>,
}

impl ExecAudit {
    pub fn format_start(&self) -> String {
        format!(
            "stack exec start: caller={} stack={} unit={} command={:?}",
            self.caller, self.stack, self.unit, self.command
        )
    }

    pub fn format_end(&self, exit_code: Option<i32>, error: Option<&str>) -> String {
        match (exit_code, error) {
            (Some(code), None) => format!(
                "stack exec end: caller={} stack={} unit={} command={:?} exit={code}",
                self.caller, self.stack, self.unit, self.command
            ),
            (_, Some(err)) => format!(
                "stack exec end: caller={} stack={} unit={} command={:?} error={err:?}",
                self.caller, self.stack, self.unit, self.command
            ),
            (None, None) => format!(
                "stack exec end: caller={} stack={} unit={} command={:?} closed",
                self.caller, self.stack, self.unit, self.command
            ),
        }
    }

    // [spec:ars:req:stack.exec.grant+1]
    pub fn emit_start(&self) {
        info!("{}", self.format_start());
    }

    // [spec:ars:req:stack.exec.grant+1]
    pub fn emit_end(&self, exit_code: Option<i32>, error: Option<&str>) {
        info!("{}", self.format_end(exit_code, error));
    }
}

/// Refuses interactive exec unless `[stacks.grants.<stack>]` explicitly sets
/// `allow_exec = true`.
// [spec:ars:req:stack.exec.grant+1]
pub fn check_exec_grant(config: &Config, stack: &str) -> Result<()> {
    let stacks = config.stacks()?;
    let grant = stacks.grant(stack)?;
    ensure!(
        grant.allow_exec,
        "interactive exec into stack {stack} is denied: set allow_exec = true in [stacks.grants.{stack}]"
    );
    Ok(())
}

/// Connects to a Firecracker guest vsock port through the VM's host-side
/// `v.sock` Unix socket using Firecracker's `CONNECT <port>\n` handshake.
// [spec:ars:req:stack.exec.pty]
#[cfg(unix)]
pub fn connect_firecracker_vsock(vsock_path: &Path, port: u32) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(vsock_path)
        .with_context(|| format!("connecting to guest vsock {}", vsock_path.display()))?;
    writeln!(stream, "CONNECT {port}")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut reply = String::new();
    reader.read_line(&mut reply)?;
    ensure!(
        reply.starts_with("OK "),
        "Firecracker vsock CONNECT {port} failed: {}",
        reply.trim()
    );
    Ok(stream)
}

/// Resolves the live Firecracker `v.sock` path for `<stack>:<unit>` (using the
/// active slot when the unit deploys with `deploy = "overlap"`).
#[cfg(target_os = "linux")]
pub fn resolve_unit_vsock_path(config: &Config, stack: &str, unit: &str) -> Result<PathBuf> {
    let lock = StacksLock::acquire(&config.state_dir)?;
    let reg = registration::load(&lock, stack)?
        .with_context(|| format!("stack {stack} is not registered"))?;
    let (_, def) = reg
        .unit(unit)
        .with_context(|| format!("stack {stack} has no unit {unit}"))?;
    let assignments = Assignments::load(&lock)?;
    let slot = def
        .is_overlap()
        .then(|| assignments.active_slot(stack, unit).unwrap_or(Slot::A));
    let key = slot_unit_key(unit, slot);
    let live = RunningRecord::load_live(&lock, stack, &key)?;
    ensure!(
        live.is_some(),
        "unit {stack}:{unit} is not currently running"
    );
    let jail_paths = slot::jail_paths_under(jail_base(&config.state_dir, stack), config, &key);
    Ok(jail_paths.root.join(jail::VSOCK))
}

#[cfg(target_os = "linux")]
fn current_caller_identity() -> String {
    let uid = unsafe { libc::geteuid() };
    let user = std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| format!("uid:{uid}"));
    format!("cli:{user}(uid={uid})")
}

#[cfg(target_os = "linux")]
fn terminal_size() -> (u16, u16) {
    let mut ws = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ as _, &mut ws) } == 0;
    if ok && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col, ws.ws_row)
    } else {
        (80, 24)
    }
}

/// Runs `arsonist stack exec <stack> <unit> -- <command...>` against a running
/// unit, enforcing `[stacks.grants.<stack>] allow_exec = true` and auditing
/// session start and end to the host journal.
// [spec:ars:req:stack.exec.grant+1]
// [spec:ars:req:stack.exec.pty]
// [spec:ars:req:stack.exec.lifecycle]
#[cfg(target_os = "linux")]
pub fn run_cli(config_path: &Path, stack: &str, unit: &str, command: Vec<String>) -> Result<i32> {
    ensure!(!command.is_empty(), "exec requires a command to run");
    let config = Config::load(config_path)?;
    check_exec_grant(&config, stack)?;
    let vsock_path = resolve_unit_vsock_path(&config, stack, unit)?;
    let audit = ExecAudit {
        caller: current_caller_identity(),
        stack: stack.to_owned(),
        unit: unit.to_owned(),
        command: command.clone(),
    };
    audit.emit_start();

    let result = (|| -> Result<i32> {
        let mut stream = connect_firecracker_vsock(&vsock_path, EXEC_VSOCK_PORT)?;
        let (cols, rows) = terminal_size();
        let term = std::env::var("TERM").ok();
        write_exec_frame(
            &mut stream,
            &ExecWireFrame::Start(ExecStart {
                command,
                cols,
                rows,
                term,
            }),
        )?;

        let mut writer = stream.try_clone()?;
        let stdin_pump = thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = write_exec_frame(&mut writer, &ExecWireFrame::Close);
                        break;
                    }
                    Ok(n) => {
                        if write_exec_frame(&mut writer, &ExecWireFrame::Input(buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = write_exec_frame(&mut writer, &ExecWireFrame::Close);
                        break;
                    }
                }
            }
        });

        let mut stdout = io::stdout().lock();
        let mut exit_code = 1;
        while let Some(frame) = read_exec_frame(&mut stream)? {
            match frame {
                ExecWireFrame::Output(bytes) => {
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                }
                ExecWireFrame::Exit(code) => {
                    exit_code = code;
                    break;
                }
                ExecWireFrame::Error(msg) => bail!("guest exec error: {msg}"),
                _ => {}
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Both);
        drop(stdin_pump);
        Ok(exit_code)
    })();

    match &result {
        Ok(code) => audit.emit_end(Some(*code), None),
        Err(err) => audit.emit_end(None, Some(&format!("{err:#}"))),
    }
    result
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::{fs, os::unix::net::UnixListener};

    use super::*;
    use crate::stack::testing::DIGEST;
    #[cfg(unix)]
    use crate::stack::testing::temp_dir;

    // [spec:ars:req:stack.exec.grant+1/test]
    #[test]
    fn exec_grant_denies_by_default_and_audits_sessions() -> Result<(), String> {
        struct Facts {
            default_denied: bool,
            granted_allowed: bool,
            start_audit: String,
            end_audit: String,
            vsock_connect_ok: bool,
        }
        fn produce() -> Facts {
            let text = format!(
                r#"
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[stacks.grants.locked]
vcpus = 2
memory = "1G"
[stacks.grants.open]
vcpus = 2
memory = "1G"
allow_exec = true
"#
            );
            let cfg = Config::parse(&text, "c.toml".as_ref(), 4).unwrap();
            let default_denied = check_exec_grant(&cfg, "locked").is_err();
            let granted_allowed = check_exec_grant(&cfg, "open").is_ok();

            let audit = ExecAudit {
                caller: "mtls:ops".into(),
                stack: "open".into(),
                unit: "web".into(),
                command: vec!["/bin/sh".into()],
            };
            let start_audit = audit.format_start();
            let end_audit = audit.format_end(Some(0), None);

            #[cfg(unix)]
            let vsock_connect_ok = {
                let dir = temp_dir("exec-vsock");
                let sock = dir.join("v.sock");
                let listener = UnixListener::bind(&sock).unwrap();
                let srv = thread::spawn(move || {
                    let (mut conn, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    BufReader::new(&conn).read_line(&mut line).unwrap();
                    if line == format!("CONNECT {EXEC_VSOCK_PORT}\n") {
                        conn.write_all(b"OK 42000\n").unwrap();
                    }
                });
                let ok = connect_firecracker_vsock(&sock, EXEC_VSOCK_PORT).is_ok();
                srv.join().unwrap();
                let _ = fs::remove_dir_all(&dir);
                ok
            };
            #[cfg(not(unix))]
            let vsock_connect_ok = true;

            Facts {
                default_denied,
                granted_allowed,
                start_audit,
                end_audit,
                vsock_connect_ok,
            }
        }
        fn check(
            Facts {
                default_denied,
                granted_allowed,
                start_audit,
                end_audit,
                vsock_connect_ok,
            }: Facts,
        ) -> Result<(), String> {
            if !default_denied {
                return Err("expected exec to be denied by default".into());
            }
            if !granted_allowed {
                return Err("expected allow_exec = true grant to permit exec".into());
            }
            if !start_audit.contains("caller=mtls:ops")
                || !start_audit.contains("stack=open")
                || !start_audit.contains("unit=web")
                || !start_audit.contains("/bin/sh")
            {
                return Err(format!("start audit missing fields: {start_audit}"));
            }
            if !end_audit.contains("caller=mtls:ops")
                || !end_audit.contains("stack=open")
                || !end_audit.contains("unit=web")
                || !end_audit.contains("exit=0")
            {
                return Err(format!("end audit missing fields: {end_audit}"));
            }
            if !vsock_connect_ok {
                return Err("Firecracker vsock CONNECT handshake failed".into());
            }
            Ok(())
        }
        check(produce())
    }
}
