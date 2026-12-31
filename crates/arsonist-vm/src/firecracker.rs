//! Firecracker itself: installing the pinned release, and its API.

use std::fs;
#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arsonist_base::info;
use arsonist_oci::registry::sha256_hex;

pub const VERSION: &str = "v1.17.0";
const SHA256: &str = "06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558";
const ARCH: &str = "x86_64";

/// The most of an API response read; Firecracker's answers are far smaller.
#[cfg(unix)]
const MAX_RESPONSE: usize = 64 << 10;

/// Connects to a jailed Firecracker's API socket. Firecracker owns its
/// jail's root and could replace the socket with a symbolic link to a host
/// socket, so anything that is not a socket itself is refused.
#[cfg(unix)]
fn connect_api(api_socket: &Path, timeout: Duration) -> io::Result<UnixStream> {
    if !fs::symlink_metadata(api_socket)?.file_type().is_socket() {
        return Err(io::Error::other(format!(
            "{} is not a socket",
            api_socket.display()
        )));
    }
    let s = UnixStream::connect(api_socket)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}

/// Ask the guest to finish up, as Ctrl-Alt-Del on its keyboard. True if
/// Firecracker took the request.
// [spec:ars:req:runtime.slots.stop]
#[cfg(unix)]
pub fn send_ctrl_alt_del(api_socket: &Path) -> bool {
    let attempt = || -> std::io::Result<bool> {
        let mut s = connect_api(api_socket, Duration::from_secs(5))?;
        let body = r#"{"action_type":"SendCtrlAltDel"}"#;
        write!(
            s,
            "PUT /actions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        let mut status = [0u8; 12];
        s.read_exact(&mut status)?;
        Ok(status.starts_with(b"HTTP/1.1 2"))
    };
    attempt().unwrap_or(false)
}

#[cfg(not(unix))]
pub fn send_ctrl_alt_del(_api_socket: &Path) -> bool {
    false
}

/// The instance's state as Firecracker's API reports it, such as
/// `Not started` or `Running`; None while it does not answer. What it
/// answers is bounded and only parsed as JSON, since a compromised guest
/// may have taken Firecracker over.
// [spec:ars:req:stack.files.at-rest]
#[cfg(unix)]
pub fn instance_state(api_socket: &Path) -> Option<String> {
    let mut s = connect_api(api_socket, Duration::from_secs(1)).ok()?;
    s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n")
        .ok()?;
    parse_instance_state(&read_response(&mut s).ok()?)
}

/// One response: up to its `Content-Length`, or to the end of the stream.
#[cfg(unix)]
fn read_response(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut buf = vec![];
    let mut chunk = [0u8; 4096];
    while !response_complete(&buf) {
        if buf.len() >= MAX_RESPONSE {
            return Err(io::Error::other("the API's response is too long"));
        }
        let n = from.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

#[cfg(unix)]
fn split_response(buf: &[u8]) -> Option<(&str, &[u8])> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..end]).ok()?;
    Some((head, &buf[end + 4..]))
}

#[cfg(unix)]
fn content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

#[cfg(unix)]
fn response_complete(buf: &[u8]) -> bool {
    split_response(buf)
        .and_then(|(head, body)| Some(body.len() >= content_length(head)?))
        .unwrap_or(false)
}

#[cfg(unix)]
fn parse_instance_state(response: &[u8]) -> Option<String> {
    let (head, body) = split_response(response)?;
    if !head.starts_with("HTTP/1.1 200 ") {
        return None;
    }
    let body = match content_length(head) {
        Some(len) => body.get(..len)?,
        None => body,
    };
    let info: serde_json::Value = serde_json::from_slice(body).ok()?;
    info.get("state")?.as_str().map(String::from)
}

fn installed_version(bin: &Path) -> Option<String> {
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

// [spec:ars:req:runtime.boot.firecracker-release]
pub fn install(bin_dir: &Path) -> Result<()> {
    if installed_version(&bin_dir.join("firecracker")).is_some_and(|v| v.contains(VERSION)) {
        info!("Firecracker {VERSION} is already installed");
        return Ok(());
    }
    let url = format!(
        "https://github.com/firecracker-microvm/firecracker/releases/download/{VERSION}/firecracker-{VERSION}-{ARCH}.tgz"
    );
    info!("downloading {url}");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut resp = ureq::get(&url)
        .call()
        .with_context(|| format!("GET {url}"))?;
    let data = resp
        .body_mut()
        .with_config()
        .limit(256 << 20)
        .read_to_vec()?;
    let actual = sha256_hex(&data);
    if actual != SHA256 {
        bail!("{url}: sha256 is {actual}, arsonist pins {SHA256}");
    }
    let dir = format!("release-{VERSION}-{ARCH}");
    let wanted = [
        (format!("{dir}/firecracker-{VERSION}-{ARCH}"), "firecracker"),
        (format!("{dir}/jailer-{VERSION}-{ARCH}"), "jailer"),
    ];
    let mut found = 0;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&data[..]));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let Some((_, name)) = wanted.iter().find(|(p, _)| *p == path) else {
            continue;
        };
        let dest = bin_dir.join(name);
        let tmp = bin_dir.join(format!(".{name}.new"));
        let mut out = fs::File::create(&tmp)?;
        std::io::copy(&mut entry, &mut out)?;
        drop(out);
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, &dest)?;
        info!("installed {}", dest.display());
        found += 1;
    }
    if found != wanted.len() {
        bail!("{url} does not hold firecracker and jailer where expected");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:stack.files.at-rest/test]
    #[cfg(unix)]
    #[test]
    fn instance_state_reads_only_the_api_answer() {
        let ok = |body: &str| {
            format!(
                "HTTP/1.1 200 \r\nServer: Firecracker API\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let running = ok(
            r#"{"id":"anonymous-instance","state":"Running","vmm_version":"1.17.0","app_name":"Firecracker"}"#,
        );
        assert_eq!(
            parse_instance_state(running.as_bytes()).as_deref(),
            Some("Running")
        );
        let parse = |text: &str| parse_instance_state(text.as_bytes());
        assert_eq!(
            parse(&ok(r#"{"state":"Not started"}"#)).as_deref(),
            Some("Not started")
        );
        assert_eq!(parse(&running.replace(" 200 ", " 400 ")), None);
        assert_eq!(parse(&ok(r#"{"state":7}"#)), None);
        assert_eq!(parse(&ok("not json")), None);
        assert_eq!(parse("HTTP/1.1 200 \r\nContent-Length: 5"), None);
        let cut = running.replace("Content-Length: 9", "Content-Length: 1");
        assert_eq!(parse(&cut), None, "a body cut short is no answer");
        assert!(!response_complete(&running.as_bytes()[..running.len() - 1]));
        assert!(response_complete(running.as_bytes()));
        let mut endless = std::io::repeat(b'x');
        assert!(read_response(&mut endless).is_err());

        let dir = std::env::temp_dir().join(format!("arsonist-fc-api-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("firecracker.socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut request = [0u8; 16];
            s.read_exact(&mut request).unwrap();
            assert!(request.starts_with(b"GET / HTTP/1.1"));
            s.write_all(running.as_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        assert_eq!(instance_state(&socket).as_deref(), Some("Running"));
        server.join().unwrap();

        let link = dir.join("link.socket");
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        assert!(connect_api(&link, Duration::from_secs(1)).is_err());
        assert_eq!(instance_state(&link), None);
        assert!(!send_ctrl_alt_del(&link));
        fs::remove_dir_all(&dir).unwrap();
    }

    // [spec:ars:req:runtime.boot.firecracker-release/test]
    #[test]
    fn the_kernel_is_configured_for_the_installed_firecracker() {
        let dockerfile = include_str!("../../../kernel/Dockerfile");
        let pinned = dockerfile
            .lines()
            .find_map(|l| l.strip_prefix("ARG FIRECRACKER_VERSION="))
            .expect("kernel/Dockerfile pins FIRECRACKER_VERSION");
        assert_eq!(pinned, VERSION);
    }
}
