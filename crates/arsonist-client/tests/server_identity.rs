//! A client sends nothing to a socket that another account serves.
#![cfg(unix)]

use std::{
    fs,
    io::Read,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    thread,
};

use arsonist_client::Client;

fn private_dir(tag: &str) -> PathBuf {
    let dir = Path::new("/tmp").join(format!("arsonist-client-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    dir
}

// [spec:ars:req:sandbox.daemon.server-identity/test]
// [spec:ars:def:sandbox.client/test]
#[test]
fn the_cli_sends_nothing_to_other_accounts() {
    let me = unsafe { libc::geteuid() };
    if me == 0 {
        eprintln!("skipped: root serves any socket root binds");
        return;
    }
    let dir = private_dir("squat");
    let sock = dir.join("daemon.sock");
    let squatter = UnixListener::bind(&sock).unwrap();
    // What each of two clients sends before it ends its request or
    // hangs up.
    let heard = thread::spawn(move || {
        let mut heard = Vec::new();
        for _ in 0..2 {
            let (mut conn, _) = squatter.accept().unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 1024]);
            while !got.ends_with(b"\r\n\r\n") {
                match conn.read(&mut buf).unwrap() {
                    0 => break,
                    n => got.extend_from_slice(&buf[..n]),
                }
            }
            heard.push(got);
        }
        heard
    });
    let err = Client::new(&sock).health().unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("uid {me} serves it, not root")),
        "{err:#}"
    );
    // The same socket hears a client that expects this account.
    assert!(Client::new(&sock).served_by(me).health().is_err());
    let heard = heard.join().unwrap();
    assert!(heard[0].is_empty(), "the squatter was sent {:?}", heard[0]);
    assert!(heard[1].starts_with(b"GET /v1/health "));
    fs::remove_dir_all(dir).unwrap();
}
