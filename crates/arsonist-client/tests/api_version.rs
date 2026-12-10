//! A client asks a daemon for its health before anything else, and sends
//! nothing more to one whose API it does not support.
#![cfg(unix)]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixListener,
    path::Path,
    thread,
};

use arsonist_client::{API_VERSION, Client, UnsupportedDaemon};

/// Answer each connection's request with `health` for a health request
/// and `[]` for any other, and return the request lines heard.
fn fake_daemon(listener: UnixListener, health: &'static str, answers: usize) -> Vec<String> {
    let mut heard = Vec::new();
    for _ in 0..answers {
        let (conn, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(conn.try_clone().unwrap());
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            head.push(line.trim_end().to_owned());
        }
        let body = if head[0].starts_with("GET /v1/health ") {
            health
        } else {
            "[]"
        };
        let mut conn = conn;
        write!(
            conn,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        heard.push(head.join("|"));
    }
    heard
}

fn socket(tag: &str) -> (std::path::PathBuf, UnixListener) {
    let dir = Path::new("/tmp").join(format!("arsonist-api-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let sock = dir.join("daemon.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    (sock, listener)
}

const FIRST: &str = r#"{"ok":true,"version":"0.1.0","active_runs":0}"#;
const SECOND: &str =
    r#"{"ok":true,"version":"0.2.0","api_version":2,"min_client_api_version":1,"active_runs":0}"#;

// [spec:ars:req:sandbox.daemon.api-version/test]
// [spec:ars:def:sandbox.client/test]
#[test]
fn an_unsupported_daemon_hears_only_health() {
    let me = unsafe { libc::geteuid() };
    let (sock, listener) = socket("old");
    let daemon = thread::spawn(move || fake_daemon(listener, FIRST, 1));
    let client = Client::new(&sock).served_by(me);
    let err = client.list_runs().unwrap_err();
    let unsupported = err.downcast_ref::<UnsupportedDaemon>().expect("{err:#}");
    assert_eq!(unsupported.health.api_version, 1);
    let heard = daemon.join().unwrap();
    assert_eq!(heard.len(), 1);
    assert!(heard[0].starts_with("GET /v1/health "), "{heard:?}");
    fs::remove_dir_all(sock.parent().unwrap()).unwrap();
}

// [spec:ars:req:sandbox.daemon.api-version/test]
#[test]
fn a_supported_daemon_is_asked_once() {
    let me = unsafe { libc::geteuid() };
    let (sock, listener) = socket("new");
    let daemon = thread::spawn(move || fake_daemon(listener, SECOND, 3));
    let client = Client::new(&sock).served_by(me);
    assert!(client.list_runs().unwrap().is_empty());
    assert!(client.clone().list_runs().unwrap().is_empty());
    let heard = daemon.join().unwrap();
    assert!(heard[0].starts_with("GET /v1/health "), "{heard:?}");
    assert!(heard[1].starts_with("GET /v1/runs ") && heard[2].starts_with("GET /v1/runs "));
    let header = format!("X-Arsonist-Api-Version: {API_VERSION}");
    assert!(heard.iter().all(|h| h.contains(&header)), "{heard:?}");
    fs::remove_dir_all(sock.parent().unwrap()).unwrap();
}
