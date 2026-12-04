use std::{io::BufRead, path::Path};

use super::*;

// [spec:ars:req:crabapple.guest.protocol/test]
// [spec:ars:req:crabapple.guest.job/test]
#[test]
fn the_job_line_is_followed_by_its_files() {
    let dir = nix::unistd::mkdtemp("/tmp/arsonist-job-XXXXXX").unwrap();
    fs::write(dir.join("token"), "secret-token\n").unwrap();
    fs::write(dir.join("known_hosts"), "github.com ssh-ed25519 AAAA\n").unwrap();
    fs::create_dir(dir.join("hooks")).unwrap();
    fs::write(dir.join("hooks/environment"), "#!/bin/sh\n").unwrap();
    let config = Config::parse(
        &format!(
            r#"
backend = "crabapple"
[buildkite]
token_file = "{dir}/token"
args = ["--no-pty"]
[cache]
paths = ["/Users/admin/Library/Caches"]
[[files]]
host = "{dir}/known_hosts"
guest = "/Users/admin/.ssh/known_hosts"
[[files]]
host = "{dir}/hooks"
guest = "/opt/buildkite/hooks"
[pools.macos]
image = "macos-image"
count = 1
memory = "8G"
tags = ["queue=macos"]
"#,
            dir = dir.display()
        ),
        Path::new("/etc/arsonist/config.toml"),
        4,
    )
    .unwrap();
    let image = images::Version {
        dir: dir.clone(),
        meta: images::Meta {
            image: "macos-image@sha256:1".into(),
            env: vec![("LANG".into(), "en_US.UTF-8".into())],
            macos: None,
        },
    };
    let mut bytes = job(&config, &config.slots[0], &image, "host-macos-1", true).unwrap();
    bytes.extend(b"\"drain\"\n");

    let mut reader = io::BufReader::new(&bytes[..]);
    let unpacked = dir.join("guest");
    let job = guest::receive(&mut reader, &unpacked).unwrap();
    assert_eq!(
        job.agent,
        [
            "buildkite-agent",
            "start",
            "--disconnect-after-job",
            "--no-pty"
        ]
    );
    assert_eq!(job.env[0], ("LANG".into(), "en_US.UTF-8".into()));
    assert!(
        job.env
            .contains(&("BUILDKITE_AGENT_TOKEN".into(), "secret-token".into()))
    );
    assert!(
        job.env
            .contains(&("BUILDKITE_AGENT_NAME".into(), "host-macos-1".into()))
    );
    assert_eq!(job.cache.unwrap().paths, ["/Users/admin/Library/Caches"]);
    assert!(job.ssh_agent);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(
        serde_json::from_str::<ToGuest>(&line).unwrap(),
        ToGuest::Drain
    );
    assert_eq!(
        fs::read_to_string(unpacked.join("Users/admin/.ssh/known_hosts")).unwrap(),
        "github.com ssh-ed25519 AAAA\n"
    );
    assert_eq!(
        fs::read_to_string(unpacked.join("opt/buildkite/hooks/environment")).unwrap(),
        "#!/bin/sh\n"
    );
    fs::remove_dir_all(dir).unwrap();
}
