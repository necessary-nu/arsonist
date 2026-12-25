//! A run's environment and inline files never come back out of the daemon:
//! not in an answer, an error, a listing, its health or a log line.

use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use arsonist_client::{Client, InlineFile, RunIo, RunRequest};
use indexmap::IndexMap;

use super::{Limits, serve_until};
use crate::{
    config::{Config, DaemonTrust},
    sandbox::{runtime::SandboxManager, trust::Access},
};

const SECRET: &str = "hunter2-c0ffee";
const SECRET_NUMBER: &str = "98765432123456789";

fn ask_raw(sock: &Path, body: &str) -> String {
    let mut conn = UnixStream::connect(sock).unwrap();
    write!(
        conn,
        "POST /v1/runs HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    conn.read_to_string(&mut answer).unwrap();
    answer
}

// [spec:ars:req:sandbox.run.secrets-at-rest+1/test]
#[test]
fn secrets_never_leave_the_daemon() {
    let dir = nix::unistd::mkdtemp("/tmp/arsonist-secrets-XXXXXX").unwrap();
    let text = format!(
        "state_dir = {:?}\n\n[runner]\ncommand = [\"/bin/true\"]\n\n[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\nmax_concurrent = 1\n",
        dir.display().to_string()
    );
    let config = Config::parse(&text, Path::new("c.toml"), 8).unwrap();
    crate::sandbox::images::plant_run(&config, "ghcr.io/example/ci:1");
    let manager = Arc::new(SandboxManager::new(config.into()).unwrap());
    let sock = dir.join("daemon.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let me = nix::unistd::geteuid().as_raw();
    let server = {
        let (sock, shutdown) = (sock.clone(), shutdown.clone());
        let access = Access {
            allowed_uids: vec![],
            system_uid: me,
            ssh_agent_peers: vec![],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        let limits = Limits {
            requests: 4,
            streams: 4,
            request_timeout: Duration::from_secs(5),
        };
        thread::spawn(move || serve_until(&sock, manager, access, limits, shutdown).unwrap())
    };
    while !sock.exists() {
        thread::sleep(Duration::from_millis(10));
    }

    let client = Client::new(&sock).served_by(me);
    let request = RunRequest {
        command: Some(vec!["/bin/true".into()]),
        env: IndexMap::from([("TOKEN".into(), SECRET.into())]),
        files: vec![InlineFile::new("/etc/key", SECRET.as_bytes(), 0o600)],
        labels: [("job".to_string(), "1".to_string())].into(),
        ..RunRequest::new("ghcr.io/example/ci:1")
    };
    // The run starts and then fails: this host has no guest init for it.
    let mut said = Vec::new();
    let ndjson = client.run_ndjson(&request, |event| said.push(format!("{event:?}")));
    said.push(format!("{:#}", ndjson.unwrap_err()));
    assert!(
        said[0].contains("job"),
        "the started event carries labels: {said:?}"
    );
    let stderr = Arc::new(Mutex::new(Vec::new()));
    let io = RunIo {
        on_stderr: Box::new({
            let stderr = stderr.clone();
            move |bytes| stderr.lock().unwrap().extend_from_slice(bytes)
        }),
        ..RunIo::discard()
    };
    let framed = client.run_framed(&request, io);
    said.push(format!("{framed:?}"));
    said.push(String::from_utf8_lossy(&stderr.lock().unwrap()).into_owned());
    // Requests the daemon cannot take, with a secret where serde would
    // quote a value.
    for body in [
        format!(r#"{{"image":"x","env":{{"TOKEN":{SECRET_NUMBER}}}}}"#),
        format!(
            r#"{{"image":"x","files":[{{"guest_path":"/k","content":"{SECRET}","mode":"{SECRET}"}}]}}"#
        ),
        format!(
            r#"{{"image":"x","command":["/bin/true"],"files":[{{"guest_path":"/k","content_base64":"{SECRET}!"}}]}}"#
        ),
    ] {
        let answer = ask_raw(&sock, &body);
        assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
        said.push(answer);
    }
    said.push(serde_json::to_string(&client.list_runs().unwrap()).unwrap());
    said.push(serde_json::to_string(&client.health().unwrap()).unwrap());
    shutdown.store(true, Ordering::Release);
    server.join().unwrap();

    said.extend(crate::log::WRITTEN.lock().unwrap().iter().cloned());
    for line in &said {
        for secret in [SECRET, SECRET_NUMBER] {
            assert!(!line.contains(secret), "{secret} leaked: {line}");
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
