use std::{cell::Cell, collections::BTreeMap};

use super::protocol::Job;
use super::*;
use crate::{config::Config, images::Meta};

pub(super) fn job() -> Result<settings::Prepared> {
    Ok(settings::Prepared {
        job: Job {
            hostname: "guest".into(),
            slot: "mac-1".into(),
            host: "host".into(),
            image: "image@digest".into(),
            arsonist: "test".into(),
            env: BTreeMap::from([("BUILDKITE_AGENT_TOKEN".into(), "test-secret".into())]),
            agent: vec![],
            inputs: None,
            cache: None,
            signing: false,
        },
        inputs: None,
        signing: None,
    })
}

pub(super) fn event(sequence: u64, event: GuestEvent) -> GuestMessage {
    GuestMessage {
        version: VERSION,
        boot_id: (sequence > 0).then(|| "current".into()),
        sequence,
        event,
    }
}

fn bind(session: &mut Session) {
    session.accept(event(0, GuestEvent::Hello {}), job).unwrap();
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), job)
        .unwrap();
}

// [spec:ars:req:crabapple.guest.protocol/test]
#[test]
fn credentials_require_binding_before_agent_readiness() {
    let mut session = Session::new("current".into(), None);
    let released = Cell::new(0);
    let settings = || {
        released.set(released.get() + 1);
        job()
    };
    session
        .accept(event(0, GuestEvent::Hello {}), settings)
        .unwrap();
    assert_eq!(released.get(), 0);
    assert!(!session.ready());
    assert!(!String::from_utf8_lossy(&session.outgoing).contains("test-secret"));
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), settings)
        .unwrap();
    assert_eq!(released.get(), 1);
    assert!(!session.ready());
    session
        .accept(event(2, GuestEvent::AgentReady {}), settings)
        .unwrap();
    assert!(session.ready());
    assert_eq!(session.completed(), None);
    session
        .accept(event(3, GuestEvent::Completed { success: false }), settings)
        .unwrap();
    assert_eq!(session.completed(), Some(false));
    assert_eq!(released.get(), 1);
    assert!(
        session
            .accept(event(4, GuestEvent::AgentReady {}), settings)
            .is_err()
    );
}

// [spec:ars:req:crabapple.guest.protocol/test]
#[test]
fn stale_or_unsupported_events_cannot_read_credentials() {
    let mut session = Session::new("current".into(), None);
    let forbidden =
        || -> Result<settings::Prepared> { panic!("credentials released to an invalid event") };
    assert!(
        session
            .accept(event(0, GuestEvent::AgentReady {}), forbidden)
            .is_err()
    );
    let mut hello = event(0, GuestEvent::Hello {});
    hello.boot_id = Some("current".into());
    assert!(session.accept(hello, forbidden).is_err());
    let mut hello = event(0, GuestEvent::Hello {});
    hello.version += 1;
    assert!(session.accept(hello, forbidden).is_err());
    session
        .accept(event(0, GuestEvent::Hello {}), forbidden)
        .unwrap();
    let mut wrong = event(1, GuestEvent::BootstrapReady {});
    wrong.boot_id = Some("previous".into());
    assert!(session.accept(wrong, forbidden).is_err());
    assert!(
        session
            .accept(event(0, GuestEvent::Hello {}), forbidden)
            .is_err()
    );
    assert!(
        session
            .accept(event(1, GuestEvent::Completed { success: true }), forbidden)
            .is_err()
    );
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), job)
        .unwrap();
    assert!(
        session
            .accept(event(1, GuestEvent::BootstrapReady {}), forbidden)
            .is_err()
    );
    assert!(
        session
            .accept(event(2, GuestEvent::Completed { success: true }), forbidden)
            .is_err()
    );
}

#[test]
fn configured_boots_drain_the_agent_before_vm_stop() {
    let mut session = Session::new("current".into(), None);
    assert!(!session.drain().unwrap());
    bind(&mut session);
    assert!(session.drain().unwrap());
    session
        .accept(event(2, GuestEvent::AgentReady {}), job)
        .unwrap();
    assert!(session.drain().unwrap());
    let messages: Vec<HostMessage> = session
        .outgoing
        .split(|byte| *byte == b'\n')
        .filter(|frame| !frame.is_empty())
        .map(|frame| serde_json::from_slice(frame).unwrap())
        .collect();
    assert_eq!(
        messages
            .iter()
            .map(|message| message.sequence)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert!(matches!(messages[2].command, HostCommand::Drain {}));
    session
        .accept(event(3, GuestEvent::Completed { success: true }), job)
        .unwrap();
    assert!(!session.drain().unwrap());
}

#[test]
fn unknown_fields_and_oversized_configuration_are_rejected() {
    assert!(
        serde_json::from_str::<GuestMessage>(
            r#"{"version":1,"sequence":0,"boot_id":null,"event":{"type":"hello","secret":"extra"}}"#
        )
        .is_err()
    );
    let mut session = Session::new("current".into(), None);
    session.accept(event(0, GuestEvent::Hello {}), job).unwrap();
    let original = session.outgoing.clone();
    assert!(
        session
            .accept(event(1, GuestEvent::BootstrapReady {}), || {
                let mut job = job()?;
                job.job.env.insert("LARGE".into(), "x".repeat(MAX_FRAME));
                Ok(job)
            })
            .is_err()
    );
    assert_eq!(session.outgoing, original);
}

pub(super) fn config() -> (Config, Meta) {
    let config = Config::parse(
        r#"
backend = "crabapple"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
[pools.mac]
image = "test"
count = 1
memory = "8G"
tags = ["queue=mac"]
"#,
        std::path::Path::new("test.toml"),
        4,
    )
    .unwrap();
    (
        config,
        Meta {
            image: "test@digest".into(),
            env: vec![],
            macos: None,
        },
    )
}

#[test]
fn job_settings_reject_worker_overrides_and_unsupported_inputs() {
    let (mut config, image) = config();
    config.buildkite.token_file = "/does/not/exist".into();
    let settings = settings::Settings::new(&config, &config.slots[0], &image, None).unwrap();
    assert!(settings.prepare().is_err());
    for arg in [
        "--spawn=2",
        "--spawn-per-cpu",
        "--spawn-with-priority=1,2",
        "--disconnect-after-job=false",
        "--",
        "--config=/tmp/agent.cfg",
        "-c",
        "-c/tmp/agent.cfg",
        "--additional-hooks-paths=/tmp/hooks",
    ] {
        config.buildkite.args = vec![arg.into()];
        assert!(
            settings::Settings::new(&config, &config.slots[0], &image, None).is_err(),
            "{arg}"
        );
    }
    config.buildkite.args.clear();
    for key in [
        "BUILDKITE_AGENT_SPAWN",
        "BUILDKITE_ADDITIONAL_HOOKS_PATHS",
        "ARSONIST_BOOTSTRAP_TOKEN",
        "ARSONIST_BOOTSTRAP_SOCKET",
    ] {
        config.pools[0].env.insert(key.into(), "override".into());
        assert!(settings::Settings::new(&config, &config.slots[0], &image, None).is_err());
        config.pools[0].env.clear();
    }
    config.cache.paths.push("/cache".into());
    assert!(settings::Settings::new(&config, &config.slots[0], &image, None).is_err());
}

#[test]
fn file_sources_are_read_only_after_boot_binding() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::fs;
    let root = nix::unistd::mkdtemp("/tmp/arsonist-host-input-test-XXXXXX").unwrap();
    let (mut config, image) = config();
    config.buildkite.token_file = root.join("token");
    fs::write(&config.buildkite.token_file, "synthetic-token").unwrap();
    config.files.push(crate::config::SharedFile {
        host: root.join("source"),
        guest: "/tmp/job-input".into(),
    });
    let settings = settings::Settings::new(&config, &config.slots[0], &image, None).unwrap();
    let mut session = Session::new("current".into(), None);
    session
        .accept(event(0, GuestEvent::Hello {}), || settings.prepare())
        .unwrap();
    assert!(session.inputs.is_none());
    assert!(!String::from_utf8_lossy(&session.outgoing).contains("synthetic-token"));
    let mut stale = event(1, GuestEvent::BootstrapReady {});
    stale.boot_id = Some("previous".into());
    assert!(session.accept(stale, || settings.prepare()).is_err());
    assert!(
        session
            .accept(event(1, GuestEvent::BootstrapReady {}), || settings
                .prepare())
            .is_err()
    );
    let data = b"input-secret".repeat(10_000);
    fs::write(root.join("source"), &data).unwrap();
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), || {
            settings.prepare()
        })
        .unwrap();
    assert!(session.phase == Phase::Inputs);
    assert!(
        session
            .accept(event(2, GuestEvent::AgentReady {}), || settings.prepare())
            .is_err()
    );
    fs::write(root.join("source"), "changed after preparation").unwrap();
    let mut archive = vec![];
    while let Some(command) = session.inputs.as_mut().unwrap().next().unwrap() {
        assert!(serde_json::to_vec(&command).unwrap().len() < MAX_FRAME);
        let HostCommand::InputChunk { offset, data } = command else {
            panic!("expected data")
        };
        assert_eq!(offset, archive.len() as u64);
        let chunk = STANDARD.decode(data).unwrap();
        assert!(chunk.len() <= protocol::INPUT_CHUNK);
        archive.extend(chunk);
    }
    assert!(archive.windows(data.len()).any(|bytes| bytes == data));
    assert!(
        !archive
            .windows(25)
            .any(|bytes| bytes == b"changed after preparation")
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cache_paths_require_an_assigned_nonoverlapping_volume() {
    let (mut config, image) = config();
    let uuid = "FE40B014-6269-4C9B-A700-5580CF0D55A2";
    assert!(settings::Settings::new(&config, &config.slots[0], &image, Some(uuid)).is_err());
    config.cache.paths.push("/cache".into());
    assert!(settings::Settings::new(&config, &config.slots[0], &image, None).is_err());
    assert!(
        settings::Settings::new(&config, &config.slots[0], &image, Some("/Volumes/cache")).is_err()
    );
    settings::Settings::new(&config, &config.slots[0], &image, Some(uuid)).unwrap();
    config.files.push(crate::config::SharedFile {
        host: "/does/not/exist".into(),
        guest: "/cache/config".into(),
    });
    assert!(settings::Settings::new(&config, &config.slots[0], &image, Some(uuid)).is_err());
    config.files[0].guest = "/".into();
    assert!(settings::Settings::new(&config, &config.slots[0], &image, Some(uuid)).is_err());
}

#[test]
// [spec:ars:req:crabapple.isolation.signing/test]
fn signing_configuration_never_serializes_host_credentials() {
    let root = nix::unistd::mkdtemp("/tmp/arsonist-signing-settings-XXXXXX").unwrap();
    let (mut config, image) = config();
    config.buildkite.token_file = root.join("token");
    std::fs::write(&config.buildkite.token_file, "synthetic-ci-token").unwrap();
    let auth = root.join("absent-host-approle.json");
    config.ssh_agent = Some(crate::config::SshAgent {
        openbao: "http://127.0.0.1:1".into(),
        key: "host-key-name".into(),
        transit_mount: "host-transit-mount".into(),
        approle_mount: "host-login-mount".into(),
        approle_file: auth.clone(),
    });
    let settings = settings::Settings::new(&config, &config.slots[0], &image, None).unwrap();
    let mut session = Session::new("current".into(), None);
    session
        .accept(event(0, GuestEvent::Hello {}), || settings.prepare())
        .unwrap();
    session
        .accept(event(1, GuestEvent::BootstrapReady {}), || {
            settings.prepare()
        })
        .unwrap();
    assert!(session.signing.is_some());
    assert!(!auth.exists());
    let wire = String::from_utf8_lossy(&session.outgoing);
    assert!(wire.contains("\"signing\":true"));
    for private in [
        "127.0.0.1",
        "host-key-name",
        "host-transit-mount",
        "host-login-mount",
        "absent-host-approle.json",
    ] {
        assert!(!wire.contains(private));
    }
    session.revoke().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
