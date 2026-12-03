use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde_json::{Value, json};

pub const AGENT: &str = "00000000-0000-4000-8000-000000000001";
pub const JOB: &str = "00000000-0000-4000-8000-000000000002";
const SECOND_JOB: &str = "00000000-0000-4000-8000-000000000004";

#[derive(Default)]
pub struct State {
    pub registrations: Vec<Value>,
    pub accepted: usize,
    pub started: usize,
    pub finished: Vec<Value>,
    pub disconnected: usize,
    pub output: Vec<u8>,
}

pub struct Server {
    pub address: SocketAddr,
    pub state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn new(env: BTreeMap<String, String>, command: String, work: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let shared = state.clone();
        let stopped = stop.clone();
        let thread = thread::spawn(move || {
            let endpoint = format!("http://{address}/");
            let mut env = env;
            env.insert("BUILDKITE_COMMAND".into(), command.clone());
            let job = json!({
                "id": JOB, "endpoint": endpoint, "state": "assigned",
                "token": "fixture-job-token", "env": env,
                "step": {"command": command},
                "chunks_max_size_bytes": 65536, "chunks_interval_seconds": 1,
                "log_max_size_bytes": 1048576
            });
            while !stopped.load(Ordering::Acquire) {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept: {error}"),
                };
                let mut request = Request::read(stream);
                let mut state = shared.lock().unwrap();
                let token = if request.path == "/register" {
                    "synthetic-ci-token"
                } else if request.path.starts_with("/jobs/")
                    && !request.path.ends_with("/accept")
                    && !request.path.ends_with("/acquire")
                {
                    "fixture-job-token"
                } else {
                    "fixture-session-token"
                };
                assert_eq!(request.headers["authorization"], format!("Token {token}"));
                if request.path == "/agentedge.v1.AgentEdgeService/StreamPings" {
                    request.respond(
                        404,
                        &json!({"code": "unimplemented", "message": "REST fixture"}),
                    );
                    continue;
                }
                let response = match (request.method.as_str(), request.path.as_str()) {
                    ("POST", "/register") => {
                        state.registrations.push(request.json());
                        json!({
                            "id": AGENT, "name": "fixture-agent", "endpoint": endpoint,
                            "access_token": "fixture-session-token", "ping_interval": 1,
                            "job_status_interval": 1, "heartbeat_interval": 1,
                            "meta_data": ["queue=synthetic"]
                        })
                    }
                    ("POST", "/connect") => json!({}),
                    ("POST", "/heartbeat") => request.json(),
                    ("GET", "/ping") if work => {
                        json!({"job": {"id": if state.accepted == 0 { JOB } else { SECOND_JOB }}})
                    }
                    ("GET", "/ping") => json!({}),
                    ("POST", "/disconnect") => {
                        state.disconnected += 1;
                        json!({})
                    }
                    ("PUT", path)
                        if path == format!("/jobs/{JOB}/accept")
                            || path == format!("/jobs/{JOB}/acquire") =>
                    {
                        state.accepted += 1;
                        assert_eq!(state.accepted, 1, "agent accepted another job");
                        job.clone()
                    }
                    ("PUT", path) if path == format!("/jobs/{JOB}/start") => {
                        state.started += 1;
                        json!({})
                    }
                    ("GET", path) if path == format!("/jobs/{JOB}") => json!({"state": "running"}),
                    ("PUT", path) if path == format!("/jobs/{JOB}/finish") => {
                        state.finished.push(request.json());
                        json!({})
                    }
                    ("POST", path) if path == format!("/jobs/{JOB}/header_times") => json!({}),
                    ("POST", path) if path == format!("/jobs/{JOB}/data/exists") => {
                        assert_eq!(request.json()["key"], "buildkite:git:commit");
                        json!({"exists": true})
                    }
                    ("POST", path) if path == format!("/jobs/{JOB}/chunks") => {
                        assert_eq!(request.headers["content-encoding"], "gzip");
                        flate2::read::GzDecoder::new(request.body.as_slice())
                            .take(1048576)
                            .read_to_end(&mut state.output)
                            .unwrap();
                        json!({})
                    }
                    _ => panic!(
                        "unexpected agent request: {} {}",
                        request.method, request.path
                    ),
                };
                request.respond(200, &response);
            }
        });
        Self {
            address,
            state,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let result = self.thread.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

struct Request {
    stream: TcpStream,
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn read(stream: TcpStream) -> Self {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap().to_string();
        let path = parts.next().unwrap().split('?').next().unwrap().to_string();
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            assert!(line.len() < 16384 && headers.len() < 100);
            let (key, value) = line.trim_end().split_once(':').unwrap();
            headers.insert(key.to_ascii_lowercase(), value.trim().to_string());
        }
        assert!(!headers.contains_key("transfer-encoding"));
        let size = headers
            .get("content-length")
            .map(|v| v.parse::<usize>().unwrap())
            .unwrap_or(0);
        assert!(size <= 1048576);
        let mut body = vec![0; size];
        reader.read_exact(&mut body).unwrap();
        Self {
            stream: reader.into_inner(),
            method,
            path,
            headers,
            body,
        }
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn respond(&mut self, status: u16, value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        write!(self.stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
        self.stream.write_all(&bytes).unwrap();
    }
}
