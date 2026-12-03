#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use signature::Verifier;
    use ssh_agent_lib::{
        blocking::Client,
        proto::{PublicCredential, SignRequest},
        ssh_key::PublicKey,
    };
    use std::{fs, os::unix::net::UnixStream, path::PathBuf, time::Duration};

    ensure!(
        !nix::unistd::getuid().is_root(),
        "unprivileged probe required"
    );
    let root = PathBuf::from(std::env::var_os("FIXTURE_ROOT").context("missing fixture root")?);
    let key = PublicKey::from_openssh(&fs::read_to_string(root.join("input/key.pub"))?)?;
    let socket =
        UnixStream::connect(std::env::var_os("SSH_AUTH_SOCK").context("missing signing socket")?)?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut client = Client::new(socket);
    let identities = client.request_identities()?;
    ensure!(
        identities.len() == 1 && identities[0].credential.key_data() == key.key_data(),
        "unexpected signing identity"
    );
    let repeat = std::env::args().nth(1).as_deref() == Some("repeat");
    for sequence in 0..10_000_u64 {
        let data = format!("macOS guest boot signature {sequence}").into_bytes();
        let signature = client.sign(SignRequest {
            credential: PublicCredential::Key(key.key_data().clone()),
            data: data.clone(),
            flags: 0,
        });
        match signature {
            Ok(signature) => {
                key.key_data().verify(&data, &signature)?;
                fs::write(root.join("signed"), sequence.to_string())?;
            }
            Err(error) => {
                fs::write(root.join("signing-closed"), error.to_string())?;
                return Err(error.into());
            }
        }
        if !repeat {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    anyhow::bail!("probe exceeded its request limit")
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() {}
