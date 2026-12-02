use std::{
    ffi::OsStr,
    fs::{File, FileTimes, Permissions},
    io::{self, Read},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Component, Path},
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use nix::{
    fcntl::{OFlag, openat},
    sys::stat::{Mode, mkdirat},
    unistd::symlinkat,
};

pub(super) fn unpack(archive: &mut File, root: &File, count: usize) -> Result<()> {
    let mut seen = vec![false; count];
    let mut directories = vec![];
    loop {
        let mut header = [0; 110];
        archive.read_exact(&mut header)?;
        ensure!(&header[..6] == b"070701", "invalid input archive header");
        let field = |index: usize| -> Result<u32> {
            Ok(u32::from_str_radix(
                std::str::from_utf8(&header[6 + index * 8..14 + index * 8])?,
                16,
            )?)
        };
        let (mode, mtime, size, namesize) = (field(1)?, field(5)?, field(6)?, field(11)?);
        ensure!(
            (2..=4096).contains(&namesize),
            "invalid input archive name length"
        );
        let mut name = vec![0; namesize as usize];
        archive.read_exact(&mut name)?;
        ensure!(
            name.pop() == Some(0) && !name.contains(&0),
            "invalid input archive name"
        );
        let name = std::str::from_utf8(&name)?;
        padding(archive, 110 + u64::from(namesize))?;
        if name == "TRAILER!!!" {
            ensure!(
                size == 0 && seen.iter().all(|seen| *seen),
                "input archive is incomplete"
            );
            ensure!(archive.read(&mut [0])? == 0, "trailing input archive data");
            break;
        }
        let components: Vec<_> = Path::new(name).components().collect();
        ensure!(
            !components.is_empty() && components.iter().all(|c| matches!(c, Component::Normal(_))),
            "invalid input archive path"
        );
        let first = components[0]
            .as_os_str()
            .to_str()
            .context("invalid input index")?;
        let index: usize = first.parse()?;
        ensure!(
            index < count && index.to_string() == first,
            "unexpected input archive root"
        );
        if components.len() == 1 {
            ensure!(!seen[index], "duplicate input archive root");
            seen[index] = true;
        }
        let mut parent = root.try_clone()?;
        for component in &components[..components.len() - 1] {
            parent = directory(&parent, component.as_os_str())?;
        }
        let name = components.last().unwrap().as_os_str();
        ensure!(
            mode & 0o6000 == 0,
            "set-ID input permissions are unsupported"
        );
        let times =
            FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime)));
        match mode & 0o170000 {
            0o040000 => {
                ensure!(size == 0, "directory input has data");
                mkdirat(&parent, name, Mode::S_IRWXU)?;
                directories.push((directory(&parent, name)?, mode, times));
            }
            0o100000 => {
                let mut file = File::from(openat(
                    &parent,
                    name,
                    OFlag::O_WRONLY
                        | OFlag::O_CREAT
                        | OFlag::O_EXCL
                        | OFlag::O_NOFOLLOW
                        | OFlag::O_CLOEXEC,
                    Mode::S_IRUSR | Mode::S_IWUSR,
                )?);
                ensure!(
                    io::copy(&mut (&mut *archive).take(u64::from(size)), &mut file)?
                        == u64::from(size),
                    "truncated input file"
                );
                file.set_permissions(Permissions::from_mode(mode & 0o1777))?;
                file.set_times(times)?;
                file.sync_all()?;
            }
            0o120000 => {
                ensure!((1..=4096).contains(&size), "invalid input symlink length");
                let mut target = vec![0; size as usize];
                archive.read_exact(&mut target)?;
                symlinkat(OsStr::from_bytes(&target), &parent, name)?;
            }
            _ => anyhow::bail!("unsupported input archive object"),
        }
        padding(archive, u64::from(size))?;
    }
    for (directory, mode, times) in directories.into_iter().rev() {
        directory.set_permissions(Permissions::from_mode(mode & 0o1777))?;
        directory.set_times(times)?;
        directory.sync_all()?;
    }
    Ok(())
}

pub(in crate::apple::guest) fn directory(parent: &File, name: &OsStr) -> Result<File> {
    Ok(File::from(openat(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?))
}

fn padding(archive: &mut File, length: u64) -> Result<()> {
    let mut bytes = [0; 3];
    let count = ((4 - length % 4) % 4) as usize;
    archive.read_exact(&mut bytes[..count])?;
    ensure!(
        bytes[..count].iter().all(|byte| *byte == 0),
        "invalid input archive padding"
    );
    Ok(())
}
