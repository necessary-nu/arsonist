use std::os::unix::fs::MetadataExt;

use super::*;
use arsonist_base::testing::temp_dir;

fn report() -> Report {
    Report {
        host: "arson-1".into(),
        network: "fdb".into(),
        pairs: vec![],
    }
}

/// A mesh that answers one request with `answer`, and hands back what it
/// was asked.
fn one_answer(path: &Path, answer: Answer) -> std::thread::JoinHandle<String> {
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        writeln!(&stream, "{}", serde_json::to_string(&answer).unwrap()).unwrap();
        line
    })
}

// [spec:ars:req:mesh.check/test]
#[test]
fn checks_are_asked_of_the_running_mesh() {
    let dir = temp_dir("mesh-control-ask");
    let path = socket_file(&dir);
    let request = Request {
        check: "fdb".into(),
        hosts: vec!["arson-1".into(), "arson-2".into()],
    };
    let e = ask(&path, &request).unwrap_err();
    assert!(
        format!("{e:#}").contains("the mesh is not running"),
        "{e:#}"
    );

    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mesh = one_answer(&path, Answer::Report(report()));
    assert_eq!(ask(&path, &request).unwrap(), report());
    let asked: Request = serde_json::from_str(&mesh.join().unwrap()).unwrap();
    assert_eq!(asked, request);

    fs::remove_file(&path).unwrap();
    let mesh = one_answer(&path, Answer::Error("no such network".into()));
    let e = ask(&path, &request).unwrap_err();
    assert_eq!(format!("{e:#}"), "the mesh: no such network");
    mesh.join().unwrap();
}

// [spec:ars:req:mesh.check/test]
#[tokio::test]
async fn the_socket_is_root_only_and_replaced() {
    let dir = temp_dir("mesh-control-bind");
    let path = socket_file(&dir);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "left by an earlier run").unwrap();
    let listener = bind(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    drop(listener);
    fs::remove_dir_all(&dir).unwrap();
    let _listener = bind(&path).unwrap();
    let dir_mode = fs::metadata(path.parent().unwrap()).unwrap().mode();
    assert_eq!(
        dir_mode & 0o777,
        0o700,
        "only root enters the mesh's directory"
    );
}
