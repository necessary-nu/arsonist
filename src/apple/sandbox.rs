use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

use super::{
    executor::{self, signature::Signature},
    permissions,
};

pub(crate) mod cleanup;
use cleanup::{Cleanup, Resource};

const BASE: &str = "nu.necessary.arsonist.crabapple";

pub fn identifier(boot: &str) -> Result<String> {
    ensure!(
        !boot.is_empty()
            && boot.len() <= 128
            && boot.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
        "invalid sandbox boot identity"
    );
    Ok(format!("{BASE}.{boot}"))
}

pub fn executable(boot: &str) -> Result<PathBuf> {
    identifier(boot)?;
    Ok(bundle_directory(boot).join("Crabapple.app/Contents/MacOS/crabapple"))
}

fn bundle_directory(boot: &str) -> PathBuf {
    Path::new("/private/tmp").join(format!("arsonist-executor-{boot}"))
}

pub(crate) struct Sandbox {
    pub executable: PathBuf,
    pub data: PathBuf,
    pub cleanup: Cleanup,
}

impl Sandbox {
    pub fn prepare(template: &Path, boot: &str, user: &nix::unistd::User) -> Result<Self> {
        ensure!(
            user.uid.as_raw() > 0 && user.gid.as_raw() > 0,
            "sandbox identity must be unprivileged"
        );
        let identifier = identifier(boot)?;
        let container = user.dir.join("Library/Containers").join(&identifier);
        let scripts = user
            .dir
            .join("Library/Application Scripts")
            .join(&identifier);
        for path in [&container, &scripts] {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(_) => anyhow::bail!("sandbox identity already has state: {}", path.display()),
            }
        }
        let root = bundle_directory(boot);
        package(template, &root, &identifier)?;
        let executable = executable(boot)?;
        let (mut command, _, mut logs) =
            executor::command(&executable, Path::new("/"), user.uid.as_raw(), &[])?;
        let mut child = command
            .arg("--help")
            .spawn()
            .context("initializing the new sandbox")?;
        drop(command);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status = match logs.relay().and_then(|()| Ok(child.try_wait()?)) {
                Ok(status) => status,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error)
                        .context("waiting for sandbox initialization; retaining its resources");
                }
            };
            if let Some(status) = status {
                logs.relay()?;
                ensure!(
                    status.success(),
                    "sandbox initialization failed; retaining its resources"
                );
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait()?;
                anyhow::bail!("sandbox initialization timed out; retaining its resources");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let container_resource = Resource::capture(&container, user.uid.as_raw())?;
        ensure!(
            container_resource.private(),
            "sandbox container must be private"
        );
        match fs::symlink_metadata(&scripts) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(&scripts)?;
                let file = directory(&scripts)?;
                nix::unistd::fchown(&file, Some(user.uid), Some(user.gid))?;
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let file = directory(&scripts)?;
        ensure!(
            file.metadata()?.uid() == user.uid.as_raw(),
            "sandbox scripts changed owner"
        );
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
        let scripts = Some(Resource::capture(&scripts, user.uid.as_raw())?);
        let cleanup = Cleanup {
            bundle: Resource::capture(&root, nix::unistd::geteuid().as_raw())?,
            container: container_resource,
            scripts,
        };
        Ok(Self {
            executable,
            data: container.join("Data"),
            cleanup,
        })
    }
}

fn package(template: &Path, root: &Path, identifier: &str) -> Result<()> {
    let signature = Signature::inspect(template)?;
    let source = template
        .parent()
        .and_then(Path::parent)
        .context("executor is not inside an application bundle")?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root)
        .context("executor bundle already exists or cannot be reserved")?;
    let contents = root.join("Crabapple.app/Contents");
    for path in [contents.join("MacOS"), contents.join("_CodeSignature")] {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(path)?;
    }
    let copied = contents.join("MacOS/crabapple");
    for (from, to) in [
        (template.to_owned(), copied.clone()),
        (source.join("Info.plist"), contents.join("Info.plist")),
        (
            source.join("_CodeSignature/CodeResources"),
            contents.join("_CodeSignature/CodeResources"),
        ),
    ] {
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&from)?;
        ensure!(
            input.metadata()?.is_file(),
            "bundle input must be a regular file"
        );
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    }
    signature.check_copy(&copied)?;
    fs::write(
        contents.join("Info.plist"),
        include_str!("../../crates/crabapple/bundle/Info.plist").replace(BASE, identifier),
    )?;
    let entitlements = root.join("entitlements.plist");
    fs::write(
        &entitlements,
        include_str!("../../crates/crabapple/bundle/entitlements.plist"),
    )?;
    fs::set_permissions(&copied, fs::Permissions::from_mode(0o755))?;
    let output = Command::new("/usr/bin/codesign")
        .env_clear()
        .args([
            "--force",
            "--sign",
            "-",
            "--identifier",
            identifier,
            "--options",
            "runtime",
            "--entitlements",
        ])
        .arg(&entitlements)
        .arg(root.join("Crabapple.app"))
        .output()?;
    ensure!(
        output.status.success(),
        "signing private executor: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Signature::inspect_as(&copied, identifier)?;
    for file in [
        contents.join("Info.plist"),
        contents.join("_CodeSignature/CodeResources"),
    ] {
        fs::set_permissions(file, fs::Permissions::from_mode(0o644))?;
    }
    fs::remove_file(entitlements)?;
    for path in [
        root.join("Crabapple.app"),
        contents.clone(),
        contents.join("MacOS"),
        contents.join("_CodeSignature"),
    ] {
        directory(&path)?.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    directory(root)?.set_permissions(fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn directory(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)?;
    permissions::require_no_acl(&file)?;
    Ok(file)
}
