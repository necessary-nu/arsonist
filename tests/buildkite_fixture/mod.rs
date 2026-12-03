use super::*;

mod api;

#[test]
fn real_agent_runs_one_job_and_drains() {
    let _serial = GUEST_TEST.lock().unwrap();
    assert!(!nix::unistd::getuid().is_root());
    let binary = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_BUILDKITE_AGENT")
            .expect("an official Buildkite 3.130+ executable is required"),
    );
    assert!(binary.is_absolute());
    let version = Command::new(&binary).arg("--version").output().unwrap();
    assert!(version.status.success());
    eprintln!("{}", String::from_utf8_lossy(&version.stdout).trim());
    for mode in [
        "success",
        "failure",
        "drain",
        "acquire-failure",
        "idle-drain",
    ] {
        let root = nix::unistd::mkdtemp("/tmp/arsonist-buildkite-test-XXXXXX").unwrap();
        std::os::unix::fs::symlink(&binary, root.join("buildkite-agent")).unwrap();
        let mut env = BTreeMap::from([
            ("BUILDKITE_JOB_ID".into(), api::JOB.into()),
            ("BUILDKITE_AGENT_ID".into(), api::AGENT.into()),
            ("BUILDKITE_AGENT_NAME".into(), "fixture-agent".into()),
            (
                "BUILDKITE_BUILD_ID".into(),
                "00000000-0000-4000-8000-000000000003".into(),
            ),
            ("BUILDKITE_ORGANIZATION_SLUG".into(), "fixture".into()),
            ("BUILDKITE_PIPELINE_SLUG".into(), "fixture".into()),
            ("BUILDKITE_PIPELINE_PROVIDER".into(), "github".into()),
            ("BUILDKITE_BUILD_NUMBER".into(), "1".into()),
            ("BUILDKITE_REPO".into(), "file:///unused".into()),
            ("BUILDKITE_COMMIT".into(), "HEAD".into()),
            ("BUILDKITE_BRANCH".into(), "fixture".into()),
            (
                "BUILDKITE_BUILD_CHECKOUT_PATH".into(),
                root.join("checkout").to_str().unwrap().into(),
            ),
        ]);
        env.insert("FIXTURE_ROOT".into(), root.to_str().unwrap().into());
        let command = format!(
            r#"set -eu
test "$ARSONIST_WORKER_TEST" = configured-environment
test "$(cat "$FIXTURE_ROOT/input/payload")" = configured-file
test "${{ARSONIST_TEST_HOST_SECRET-unset}}" = unset
printf 'job-started\n' > "$FIXTURE_ROOT/started"
printf 'real-buildkite-job-output\n'
if [ '{mode}' = drain ]; then
    while [ ! -e "$FIXTURE_ROOT/release" ]; do /bin/sleep 0.05; done
fi
case '{mode}' in *failure) exit 7 ;; esac
"#
        );
        let server = api::Server::new(env, command, mode != "idle-drain");
        let (mut child, mut socket) = start(&root);
        socket
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        assert!(matches!(event(&mut socket, 0), GuestEvent::Hello {}));
        send(&mut socket, 0, HostCommand::Challenge {});
        assert!(matches!(
            event(&mut socket, 1),
            GuestEvent::BootstrapReady {}
        ));
        let mut configuration = job(&root, mode);
        configuration.env.extend([
            (
                "PATH".into(),
                format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", root.display()),
            ),
            (
                "ARSONIST_WORKER_TEST".into(),
                "configured-environment".into(),
            ),
            (
                "BUILDKITE_AGENT_ENDPOINT".into(),
                format!("http://{}/", server.address),
            ),
            (
                "BUILDKITE_BUILD_PATH".into(),
                root.join("builds").to_str().unwrap().into(),
            ),
            ("BUILDKITE_AGENT_NAME".into(), "fixture-agent".into()),
        ]);
        configuration.agent.splice(
            2..2,
            [
                "--no-color".into(),
                format!("--hooks-path={}", root.join("input/hooks").display()),
            ],
        );
        if mode == "acquire-failure" {
            configuration
                .agent
                .insert(2, format!("--acquire-job={}", api::JOB));
        }
        let mut cpio = arsonist::initramfs::Cpio::new(vec![]);
        cpio.dir("0", 0o700).unwrap();
        cpio.file("0/payload", 0o600, b"configured-file\n").unwrap();
        cpio.dir("0/hooks", 0o700).unwrap();
        cpio.file("0/hooks/checkout", 0o700, b"#!/bin/sh\nexit 0\n")
            .unwrap();
        let archive = cpio.finish().unwrap();
        configuration.inputs = Some(Inputs {
            paths: vec![root.join("input").to_str().unwrap().into()],
            size: archive.len() as u64,
        });
        send(
            &mut socket,
            1,
            HostCommand::Configure {
                job: Box::new(configuration),
            },
        );
        send(
            &mut socket,
            2,
            HostCommand::InputChunk {
                offset: 0,
                data: STANDARD.encode(archive),
            },
        );
        send(&mut socket, 3, HostCommand::InputsDone {});
        let ready = event(&mut socket, 2);
        assert!(
            matches!(ready, GuestEvent::AgentReady {}),
            "{}",
            serde_json::to_string(&ready).unwrap()
        );
        if mode == "idle-drain" {
            send(&mut socket, 4, HostCommand::Drain {});
            send(&mut socket, 5, HostCommand::Drain {});
        }
        if mode == "drain" {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !root.join("started").exists() {
                assert!(Instant::now() < deadline, "job did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
            send(&mut socket, 4, HostCommand::Drain {});
            send(&mut socket, 5, HostCommand::Drain {});
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "drain killed the running job"
            );
            assert!(server.state.lock().unwrap().finished.is_empty());
            fs::write(root.join("release"), b"finish the running job").unwrap();
        }
        let completed = event(&mut socket, 3);
        assert!(
            matches!(completed, GuestEvent::Completed { success } if success == (mode != "acquire-failure")),
            "{}",
            serde_json::to_string(&completed).unwrap()
        );
        child.finish(true);
        let state = server.state.lock().unwrap();
        assert_eq!(state.registrations.len(), 1);
        assert!(
            state.registrations[0]["os"]
                .as_str()
                .unwrap()
                .contains("macOS")
        );
        assert_eq!(state.registrations[0]["arch"], "arm64");
        assert_eq!(
            (
                state.accepted,
                state.started,
                state.finished.len(),
                state.disconnected
            ),
            if mode == "idle-drain" {
                (0, 0, 0, 1)
            } else {
                (1, 1, 1, 1)
            }
        );
        if mode != "idle-drain" {
            assert_eq!(
                state.finished[0]["exit_status"],
                if mode.ends_with("failure") { "7" } else { "0" }
            );
            assert!(root.join("started").is_file());
            assert!(String::from_utf8_lossy(&state.output).contains("real-buildkite-job-output"));
        }
        eprintln!("real agent {mode}: passed");
        drop(state);
        drop((socket, child, server));
        let (mut restarted, mut socket) = start(&root);
        assert!(matches!(event(&mut socket, 0), GuestEvent::Hello {}));
        send(&mut socket, 0, HostCommand::Challenge {});
        assert!(matches!(event(&mut socket, 1), GuestEvent::Failed { .. }));
        restarted.finish(false);
        drop((socket, restarted));
        fs::remove_dir_all(root).unwrap();
    }
}
