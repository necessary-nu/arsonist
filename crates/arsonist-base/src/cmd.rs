//! Running the external tools arsonist still leans on: e2fsprogs,
//! erofs-utils, iproute2, nftables and systemctl.

use std::ffi::OsStr;
use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

pub struct Output {
    pub code: i32,
    pub stdout: String,
}

pub struct Cmd {
    command: Command,
    display: String,
    ok_codes: Vec<i32>,
    stdin: Option<Vec<u8>>,
}

impl Cmd {
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        let display = program.as_ref().to_string_lossy().into_owned();
        let mut command = Command::new(program);
        crate::signals::unblocked(&mut command);
        Cmd {
            command,
            display,
            ok_codes: vec![0],
            stdin: None,
        }
    }

    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.display.push(' ');
        self.display.push_str(&arg.as_ref().to_string_lossy());
        self.command.arg(arg);
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        for arg in args {
            self = self.arg(arg);
        }
        self
    }

    /// Exit codes besides 0 that are not a failure.
    pub fn ok_codes(mut self, codes: &[i32]) -> Self {
        self.ok_codes.extend_from_slice(codes);
        self
    }

    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }

    pub fn run(mut self) -> Result<Output> {
        self.command
            .stdin(if self.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = self
            .command
            .spawn()
            .with_context(|| format!("could not run {}", self.display))?;
        if let Some(data) = self.stdin.take() {
            let mut stdin = child.stdin.take().expect("stdin is piped");
            stdin
                .write_all(&data)
                .with_context(|| format!("writing to {}", self.display))?;
        }
        let out = child
            .wait_with_output()
            .with_context(|| format!("waiting for {}", self.display))?;
        let code = out.status.code().unwrap_or(-1);
        if !self.ok_codes.contains(&code) {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            bail!("{} exited with {}: {}", self.display, out.status, detail);
        }
        Ok(Output {
            code,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        })
    }

    /// Whether it exits 0. Not being able to run it at all counts as no.
    pub fn succeeds(mut self) -> bool {
        self.command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Cmd {
        crate::log::before_forking();
        Cmd::new("sh").args(["-c", script])
    }

    fn error(cmd: Cmd) -> String {
        match cmd.run() {
            Ok(out) => panic!("it exited with {}", out.code),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn output_and_code_are_returned() {
        let out = sh("echo out; echo err >&2").run().unwrap();
        assert_eq!((out.code, out.stdout.as_str()), (0, "out\n"));
    }

    #[test]
    fn arguments_are_passed_unsplit() {
        crate::log::before_forking();
        let printf = Cmd::new("printf").arg("%s|").args(["a b", "", "$c"]);
        assert_eq!(printf.display, "printf %s| a b  $c");
        assert_eq!(printf.run().unwrap().stdout, "a b||$c|");
    }

    #[test]
    fn standard_input_reaches_the_command_whole() {
        let sent = "a line\n".repeat(20_000);
        let out = sh("wc -l").stdin(sent).run().unwrap();
        assert_eq!(out.stdout.trim(), "20000");
        let out = sh("cat").run().unwrap();
        assert_eq!(out.stdout, "", "with none given it reads nothing");
    }

    #[test]
    fn failures_name_the_command_and_what_it_said() {
        let e = error(sh("echo out; echo why >&2; exit 3"));
        assert!(e.starts_with("sh -c echo out;"), "{e}");
        assert!(e.contains('3') && e.ends_with(": why"), "{e}");
        let e = error(sh("echo only out; exit 1"));
        assert!(e.ends_with(": only out"), "{e}");
        let e = error(Cmd::new("arsonist-no-such-program"));
        assert!(e.contains("could not run arsonist-no-such-program"), "{e}");
    }

    #[test]
    fn listed_codes_are_not_failures() {
        let out = sh("exit 2").ok_codes(&[1, 2]).run().unwrap();
        assert_eq!(out.code, 2);
        assert!(sh("exit 3").ok_codes(&[1, 2]).run().is_err());
    }

    #[test]
    fn success_is_exiting_with_zero() {
        assert!(sh("exit 0").succeeds());
        assert!(!sh("exit 2").ok_codes(&[2]).succeeds());
        assert!(!Cmd::new("arsonist-no-such-program").succeeds());
    }
}
