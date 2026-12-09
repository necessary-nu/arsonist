//! Minimal synchronous QEMU Machine Protocol (QMP) client over Unix sockets.

#[cfg(unix)]
use std::io::BufReader;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

/// Synchronous QMP JSON-lines client generic over its reader/writer halves.
// [spec:ars:req:windows-kvm.executor.qmp]
pub struct QmpClient<R, W> {
    reader: R,
    writer: W,
}

#[cfg(unix)]
impl QmpClient<BufReader<std::os::unix::net::UnixStream>, std::os::unix::net::UnixStream> {
    /// Connect to a QEMU QMP Unix socket with retry up to `timeout` and complete
    /// the `qmp_capabilities` handshake.
    // [spec:ars:req:windows-kvm.executor.qmp]
    pub fn connect_unix(path: &Path, timeout: Duration) -> Result<Self> {
        use std::os::unix::net::UnixStream;

        let deadline = Instant::now() + timeout;
        let stream = loop {
            match UnixStream::connect(path) {
                Ok(s) => break s,
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("connecting to QMP socket {}", path.display()));
                }
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let reader = BufReader::new(stream.try_clone()?);
        let mut client = Self {
            reader,
            writer: stream,
        };
        client.handshake()?;
        Ok(client)
    }
}

impl<R: BufRead, W: Write> QmpClient<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    fn read_json_line(&mut self) -> Result<Value> {
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .context("reading QMP line")?;
        ensure!(n > 0, "QMP socket closed unexpectedly");
        serde_json::from_str(line.trim()).context("parsing QMP JSON response")
    }

    /// Consume the initial `{"QMP": ...}` greeting and negotiate capabilities.
    pub fn handshake(&mut self) -> Result<Value> {
        let greeting = self.read_json_line()?;
        ensure!(
            greeting.get("QMP").is_some(),
            "unexpected QMP greeting: {greeting}"
        );
        self.execute("qmp_capabilities", None)
    }

    /// Execute one QMP command, skipping asynchronous `{"event": ...}` messages
    /// until the matching `{"return": ...}` or `{"error": ...}` arrives.
    pub fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
        let req = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args }),
            None => json!({ "execute": command }),
        };
        writeln!(self.writer, "{req}").with_context(|| format!("sending QMP {command}"))?;
        self.writer
            .flush()
            .with_context(|| format!("flushing QMP {command}"))?;

        loop {
            let resp = self.read_json_line()?;
            if resp.get("event").is_some() {
                continue;
            }
            if let Some(err) = resp.get("error") {
                bail!("QMP {command} failed: {err}");
            }
            if let Some(ret) = resp.get("return") {
                return Ok(ret.clone());
            }
            bail!("unexpected QMP response to {command}: {resp}");
        }
    }

    pub fn query_status(&mut self) -> Result<String> {
        let ret = self.execute("query-status", None)?;
        ret.get("status")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .context("QMP query-status missing status field")
    }

    pub fn stop(&mut self) -> Result<()> {
        self.execute("stop", None)?;
        Ok(())
    }

    pub fn cont(&mut self) -> Result<()> {
        self.execute("cont", None)?;
        Ok(())
    }

    pub fn system_powerdown(&mut self) -> Result<()> {
        self.execute("system_powerdown", None)?;
        Ok(())
    }

    pub fn quit(&mut self) -> Result<()> {
        let _ = self.execute("quit", None);
        Ok(())
    }

    /// Hot-attach a disk image onto the VM's `virtio-scsi-pci` bus (`scsi0.0`).
    // [spec:ars:req:windows-kvm.executor.qmp]
    pub fn hot_attach_scsi_disk(
        &mut self,
        node_name: &str,
        dev_id: &str,
        path: &Path,
        format: &str,
        read_only: bool,
        lun: u32,
    ) -> Result<()> {
        ensure!(
            matches!(format, "raw" | "qcow2" | "vhdx"),
            "unsupported SCSI disk format {format:?}"
        );
        self.execute(
            "blockdev-add",
            Some(json!({
                "driver": format,
                "node-name": node_name,
                "read-only": read_only,
                "file": {
                    "driver": "file",
                    "filename": path.to_string_lossy(),
                    "locking": if read_only { "off" } else { "auto" },
                }
            })),
        )?;
        self.execute(
            "device_add",
            Some(json!({
                "driver": "scsi-hd",
                "id": dev_id,
                "bus": "scsi0.0",
                "lun": lun,
                "drive": node_name,
            })),
        )?;
        Ok(())
    }

    /// Enable `x-ignore-shared` migration capability so `memory-backend-file`
    /// RAM stays in the backing file (`MAP_PRIVATE` CoW on restore) rather than
    /// being copied into `device.state`.
    // [spec:ars:req:windows-kvm.snapshot]
    pub fn set_ignore_shared(&mut self) -> Result<()> {
        self.execute(
            "migrate-set-capabilities",
            Some(json!({
                "capabilities": [
                    { "capability": "x-ignore-shared", "state": true }
                ]
            })),
        )?;
        Ok(())
    }

    /// Save VM device/RAM state to `state_path` via QEMU's `file:` migration URI.
    pub fn migrate_to_file(&mut self, state_path: &Path, timeout: Duration) -> Result<()> {
        let uri = format!("file:{}", state_path.display());
        self.execute("migrate", Some(json!({ "uri": uri })))?;
        self.wait_migrate_complete(timeout)
    }

    /// Load VM device/RAM state from `state_path` into a `-incoming defer` QEMU.
    pub fn migrate_incoming_file(&mut self, state_path: &Path, timeout: Duration) -> Result<()> {
        let uri = format!("file:{}", state_path.display());
        self.execute("migrate-incoming", Some(json!({ "uri": uri })))?;
        self.wait_migrate_complete(timeout)
    }

    fn wait_migrate_complete(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let ret = self.execute("query-migrate", None)?;
            match ret.get("status").and_then(Value::as_str) {
                Some("completed") => return Ok(()),
                Some("failed" | "cancelled") => bail!("QMP migration failed: {ret}"),
                Some(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Some(status) => bail!("QMP migration timed out in state {status}"),
                None => bail!("QMP query-migrate missing status: {ret}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    // [spec:ars:req:windows-kvm.executor.qmp/test]
    #[test]
    fn qmp_client_handshakes_skips_events_and_hot_attaches() {
        let responses = concat!(
            "{\"QMP\":{\"version\":{\"qemu\":{\"major\":10,\"minor\":0,\"micro\":13}}}}\n",
            "{\"return\":{}}\n",
            "{\"event\":\"STOP\",\"data\":{}}\n",
            "{\"return\":{}}\n",
            "{\"return\":{}}\n",
            "{\"return\":{\"status\":\"running\"}}\n",
            "{\"return\":{}}\n",
            "{\"return\":{\"status\":\"active\"}}\n",
            "{\"return\":{\"status\":\"completed\"}}\n",
        );
        let mut sent = Vec::new();
        let mut client = QmpClient::new(Cursor::new(responses.as_bytes()), &mut sent);
        client.handshake().unwrap();
        client
            .hot_attach_scsi_disk(
                "vol0",
                "scsi-vol0",
                Path::new("/tmp/vol.img"),
                "raw",
                false,
                2,
            )
            .unwrap();
        assert_eq!(client.query_status().unwrap(), "running");
        client
            .migrate_to_file(Path::new("/tmp/state.bin"), Duration::from_secs(5))
            .unwrap();

        let cmds: Vec<Value> = String::from_utf8(sent)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(cmds[0]["execute"], "qmp_capabilities");
        assert_eq!(cmds[1]["execute"], "blockdev-add");
        assert_eq!(cmds[1]["arguments"]["node-name"], "vol0");
        assert_eq!(cmds[2]["execute"], "device_add");
        assert_eq!(cmds[2]["arguments"]["lun"], 2);
        assert_eq!(cmds[3]["execute"], "query-status");
        assert_eq!(cmds[4]["execute"], "migrate");
        assert_eq!(cmds[4]["arguments"]["uri"], "file:/tmp/state.bin");
        assert_eq!(cmds[5]["execute"], "query-migrate");
    }
}
