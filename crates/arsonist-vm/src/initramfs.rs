//! Each boot's initramfs: this very binary as `/init`, plus the boot's
//! config and shared files. The guest kernel needs no compression support
//! for it, and nothing in the image has to know about arsonist.

use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::protocol::{FileOwner, GuestConfig, GuestFile, INITRAMFS_CONFIG, INITRAMFS_DIR};

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFCHR: u32 = 0o020000;

/// An initramfs carries a boot's files and environment, so it is made
/// unreadable to anyone but the boot's UID before anything is written.
// [spec:ars:req:stack.files.at-rest]
// [spec:ars:req:sandbox.run.secrets-at-rest+1]
pub fn write_private(
    path: &Path,
    uid: u32,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    // The group is left as it is: the mode gives it nothing, and only root
    // may give a file to a group it is not in.
    fchown(&file, Some(uid), None)?;
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    let mut out = BufWriter::new(file);
    write(&mut out)?;
    out.into_inner()
        .map_err(|e| e.into_error())?
        .sync_all()
        .with_context(|| format!("writing {}", path.display()))
}

/// A `newc` cpio archive, the format the kernel unpacks an initramfs from.
pub struct Cpio<W: Write> {
    out: W,
    written: u64,
    next_ino: u32,
}

impl<W: Write> Cpio<W> {
    pub fn new(out: W) -> Self {
        Cpio {
            out,
            written: 0,
            next_ino: 1,
        }
    }

    fn put(&mut self, data: &[u8]) -> io::Result<()> {
        self.out.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    fn pad(&mut self) -> io::Result<()> {
        let n = (4 - (self.written % 4) as usize) % 4;
        self.put(&[0; 3][..n])
    }

    // [spec:ars:syn:runtime.boot.newc]
    fn entry(
        &mut self,
        name: &str,
        mode: u32,
        mtime: u32,
        rdev: (u32, u32),
        data: &[u8],
    ) -> io::Result<()> {
        let ino = self.next_ino;
        self.next_ino += 1;
        let nlink = if mode & 0o170000 == S_IFDIR { 2 } else { 1 };
        let header = format!(
            "070701{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{size:08x}{maj:08x}{min:08x}{rmaj:08x}{rmin:08x}{namesize:08x}{check:08x}",
            uid = 0,
            gid = 0,
            size = data.len(),
            maj = 0,
            min = 0,
            rmaj = rdev.0,
            rmin = rdev.1,
            namesize = name.len() + 1,
            check = 0,
        );
        self.put(header.as_bytes())?;
        self.put(name.as_bytes())?;
        self.put(&[0])?;
        self.pad()?;
        self.put(data)?;
        self.pad()
    }

    pub fn dir(&mut self, name: &str, perm: u32) -> io::Result<()> {
        self.entry(name, S_IFDIR | perm, 0, (0, 0), &[])
    }

    pub fn file(&mut self, name: &str, perm: u32, data: &[u8]) -> io::Result<()> {
        self.entry(name, S_IFREG | perm, 0, (0, 0), data)
    }

    pub fn char_device(&mut self, name: &str, perm: u32, major: u32, minor: u32) -> io::Result<()> {
        self.entry(name, S_IFCHR | perm, 0, (major, minor), &[])
    }

    /// Copy a host file or directory tree in as `name`, keeping permissions
    /// and symlinks. Everything is owned by root.
    // [spec:ars:req:runtime.boot.host-files]
    pub fn copy_from_host(&mut self, host: &Path, name: &str) -> Result<()> {
        let meta =
            std::fs::symlink_metadata(host).with_context(|| format!("{}", host.display()))?;
        let perm = meta.permissions().mode() & 0o7777;
        let mtime = meta.mtime().clamp(0, u32::MAX as i64) as u32;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = std::fs::read_link(host)?;
            self.entry(
                name,
                S_IFLNK | 0o777,
                mtime,
                (0, 0),
                target.as_os_str().as_encoded_bytes(),
            )?;
        } else if ft.is_dir() {
            self.entry(name, S_IFDIR | perm, mtime, (0, 0), &[])?;
            let mut children: Vec<_> = std::fs::read_dir(host)
                .with_context(|| format!("{}", host.display()))?
                .collect::<io::Result<_>>()?;
            children.sort_by_key(|e| e.file_name());
            for child in children {
                let child_name = child.file_name();
                let child_name = child_name.to_str().with_context(|| {
                    format!("{}: a name that is not UTF-8", child.path().display())
                })?;
                self.copy_from_host(&child.path(), &format!("{name}/{child_name}"))?;
            }
        } else if ft.is_file() {
            let data = std::fs::read(host).with_context(|| format!("{}", host.display()))?;
            self.entry(name, S_IFREG | perm, mtime, (0, 0), &data)?;
        } else {
            arsonist_base::warn!(
                "{}: not a file, directory or symlink; left out of the guest",
                host.display()
            );
        }
        Ok(())
    }

    // [spec:ars:syn:runtime.boot.newc]
    pub fn finish(mut self) -> io::Result<W> {
        self.entry("TRAILER!!!", 0, 0, (0, 0), &[])?;
        self.out.flush()?;
        Ok(self.out)
    }
}

pub enum FileSource<'a> {
    Host(&'a Path),
    Inline { data: &'a [u8], mode: u32 },
}

/// One `files` entry of a stack unit, with an absolute host path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub host: PathBuf,
    pub guest: String,
    pub owner: FileOwner,
    /// Permission bits for a file entry; a directory entry cannot have one.
    pub mode: Option<u32>,
}

/// A stack unit's files for one boot: where [`write`] reads each from, and
/// what init does with it. Resolve them again for every boot, since a host
/// file may have been replaced since the last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFiles {
    hosts: Vec<PathBuf>,
    guest: Vec<GuestFile>,
}

impl ResolvedFiles {
    /// Host paths are followed through symbolic links, so the guest gets
    /// the file or directory itself and never a link to a host path.
    // [spec:ars:req:stack.files]
    pub fn resolve(entries: &[FileEntry]) -> Result<Self> {
        let mut hosts = Vec::with_capacity(entries.len());
        let mut guest = Vec::with_capacity(entries.len());
        for entry in entries {
            let what = || format!("{} for {}", entry.host.display(), entry.guest);
            let host = std::fs::canonicalize(&entry.host).with_context(what)?;
            let meta = std::fs::metadata(&host).with_context(what)?;
            if !meta.is_file() && !meta.is_dir() {
                bail!("{}: not a file or directory", what());
            }
            if let Some(mode) = entry.mode {
                if meta.is_dir() {
                    bail!("{}: a directory takes no mode", what());
                }
                if mode & !0o7777 != 0 {
                    bail!("{}: mode {mode:#o} is not permission bits", what());
                }
            }
            hosts.push(host);
            guest.push(GuestFile {
                path: entry.guest.clone(),
                owner: Some(entry.owner),
                mode: entry.mode,
                read_only: true,
            });
        }
        Ok(ResolvedFiles { hosts, guest })
    }

    /// The paths [`Self::sources`] reads, symbolic links resolved, in entry
    /// order: what a host's grant has to allow.
    pub fn host_paths(&self) -> &[PathBuf] {
        &self.hosts
    }

    pub fn sources(&self) -> Vec<FileSource<'_>> {
        self.hosts.iter().map(|h| FileSource::Host(h)).collect()
    }

    /// The boot's [`GuestConfig::files`], in the order of [`Self::sources`].
    pub fn guest_files(&self) -> &[GuestFile] {
        &self.guest
    }
}

/// The whole initramfs for one boot.
// [spec:ars:req:runtime.boot]
pub fn write(
    out: impl Write,
    init: &[u8],
    config: &GuestConfig,
    files: &[FileSource<'_>],
) -> Result<()> {
    let mut cpio = Cpio::new(out);
    cpio.dir("dev", 0o755)?;
    // The kernel opens it for init's stdin, stdout and stderr before devtmpfs
    // is mounted.
    cpio.char_device("dev/console", 0o600, 5, 1)?;
    cpio.file("init", 0o755, init)?;
    cpio.dir(INITRAMFS_DIR, 0o700)?;
    cpio.file(INITRAMFS_CONFIG, 0o600, &serde_json::to_vec(config)?)?;
    cpio.dir(&format!("{INITRAMFS_DIR}/files"), 0o700)?;
    for (i, source) in files.iter().enumerate() {
        let name = format!("{INITRAMFS_DIR}/files/{i}");
        match source {
            FileSource::Host(host) => cpio.copy_from_host(host, &name)?,
            FileSource::Inline { data, mode } => cpio.file(&name, *mode & 0o7777, data)?,
        }
    }
    cpio.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.run.secrets-at-rest+1/test]
    #[test]
    fn private_initramfs_is_the_boots_alone() {
        let dir = std::env::temp_dir().join(format!("arsonist-initrd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("initrd.cpio");
        let uid = nix::unistd::geteuid().as_raw();
        write_private(&path, uid, |out| Ok(out.write_all(b"env and files")?)).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!((meta.mode() & 0o7777, meta.uid()), (0o400, uid));
        assert_eq!(fs::read(&path).unwrap(), b"env and files");
        // A file already there, or a link planted in its place, is refused
        // rather than written through.
        assert!(write_private(&path, uid, |_| Ok(())).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[derive(Debug)]
    struct Entry {
        name: String,
        mode: u32,
        uid: u32,
        gid: u32,
        rdev: (u32, u32),
        data: Vec<u8>,
    }

    fn parse_entries(mut data: &[u8]) -> Vec<Entry> {
        let mut out = vec![];
        let mut offset = 0usize;
        let field = |h: &[u8], i: usize| {
            u32::from_str_radix(std::str::from_utf8(&h[6 + i * 8..14 + i * 8]).unwrap(), 16)
                .unwrap()
        };
        loop {
            assert_eq!(&data[..6], b"070701", "at {offset}");
            let h = &data[..110];
            let size = field(h, 6) as usize;
            let namesize = field(h, 11) as usize;
            let name = std::str::from_utf8(&data[110..110 + namesize - 1])
                .unwrap()
                .to_string();
            let data_start = (110 + namesize).next_multiple_of(4);
            let body = data[data_start..data_start + size].to_vec();
            let next = (data_start + size).next_multiple_of(4);
            let entry = Entry {
                name,
                mode: field(h, 1),
                uid: field(h, 2),
                gid: field(h, 3),
                rdev: (field(h, 9), field(h, 10)),
                data: body,
            };
            offset += next;
            data = &data[next..];
            if entry.name == "TRAILER!!!" {
                assert!(data.is_empty());
                return out;
            }
            out.push(entry);
        }
    }

    /// (name, mode, rdev major, rdev minor, data) for each entry.
    fn parse(data: &[u8]) -> Vec<(String, u32, u32, u32, Vec<u8>)> {
        parse_entries(data)
            .into_iter()
            .map(|e| (e.name, e.mode, e.rdev.0, e.rdev.1, e.data))
            .collect()
    }

    // [spec:ars:syn:runtime.boot.newc/test]
    #[test]
    fn the_archive_is_newc_with_everything_aligned() {
        let mut buf = vec![];
        let mut cpio = Cpio::new(&mut buf);
        cpio.dir("dev", 0o755).unwrap();
        cpio.char_device("dev/console", 0o600, 5, 1).unwrap();
        cpio.file("init", 0o755, b"\x7fELF...").unwrap();
        cpio.finish().unwrap();
        assert_eq!(buf.len() % 4, 0);
        let entries = parse(&buf);
        assert_eq!(
            entries,
            [
                ("dev".into(), 0o040755, 0, 0, vec![]),
                ("dev/console".into(), 0o020600, 5, 1, vec![]),
                ("init".into(), 0o100755, 0, 0, b"\x7fELF...".to_vec()),
            ]
        );
    }

    // [spec:ars:req:runtime.boot.host-files/test]
    #[test]
    fn host_trees_come_in_whole() {
        let dir = std::env::temp_dir().join(format!("arsonist-cpio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("hooks/sub")).unwrap();
        std::fs::write(dir.join("hooks/environment"), "export A=1\n").unwrap();
        std::fs::set_permissions(
            dir.join("hooks/environment"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        std::os::unix::fs::symlink("environment", dir.join("hooks/env-link")).unwrap();

        let mut buf = vec![];
        let mut cpio = Cpio::new(&mut buf);
        cpio.copy_from_host(&dir.join("hooks"), "arsonist/files/0")
            .unwrap();
        cpio.finish().unwrap();
        let entries: Vec<_> = parse(&buf)
            .into_iter()
            .map(|(n, m, _, _, d)| (n, m, d))
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(entries[0].0, "arsonist/files/0");
        assert_eq!(entries[0].1 & 0o170000, S_IFDIR);
        assert_eq!(
            entries[1],
            (
                "arsonist/files/0/env-link".into(),
                S_IFLNK | 0o777,
                b"environment".to_vec()
            )
        );
        assert_eq!(
            entries[2],
            (
                "arsonist/files/0/environment".into(),
                S_IFREG | 0o750,
                b"export A=1\n".to_vec()
            )
        );
        assert_eq!(entries[3].0, "arsonist/files/0/sub");
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("arsonist-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry(host: PathBuf, guest: &str, owner: &str, mode: Option<u32>) -> FileEntry {
        FileEntry {
            host,
            guest: guest.into(),
            owner: owner.parse().unwrap(),
            mode,
        }
    }

    fn sample_config(files: Vec<GuestFile>) -> GuestConfig {
        GuestConfig {
            hostname: "garage".into(),
            dns: vec![],
            env: vec![],
            agent: vec!["/garage".into()],
            cache_paths: vec![],
            cache_drive: false,
            files,
            discard: false,
            ssh_agent: false,
            user: None,
            working_dir: None,
            stdio: true,
            bridges: vec![],
            volumes: vec![],
            info: crate::protocol::VmInfo {
                slot: "cicada:garage".into(),
                host: "host".into(),
                image: "image".into(),
                kernel: "kernel".into(),
                arsonist: "0".into(),
            },
            unit: None,
            power_off: false,
            step_capture: None,
        }
    }

    // [spec:ars:req:stack.files/test]
    #[test]
    fn unit_files_follow_links_into_read_only_binds() {
        let dir = scratch_dir("unit-files");
        std::fs::write(dir.join("admin_token"), "s3cret").unwrap();
        std::fs::set_permissions(
            dir.join("admin_token"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::os::unix::fs::symlink("admin_token", dir.join("current")).unwrap();
        std::fs::create_dir(dir.join("conf.d")).unwrap();
        std::fs::set_permissions(dir.join("conf.d"), std::fs::Permissions::from_mode(0o750))
            .unwrap();
        std::fs::write(dir.join("conf.d/garage.toml"), "x = 1\n").unwrap();
        std::fs::set_permissions(
            dir.join("conf.d/garage.toml"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();

        let files = ResolvedFiles::resolve(&[
            entry(
                dir.join("current"),
                "/run/secrets/admin_token",
                "10001:10001",
                Some(0o400),
            ),
            entry(dir.join("conf.d"), "/etc/garage", "0:0", None),
        ])
        .unwrap();
        let canonical = dir.canonicalize().unwrap();
        assert_eq!(
            files.host_paths(),
            [canonical.join("admin_token"), canonical.join("conf.d")]
        );
        assert_eq!(
            files.guest_files(),
            [
                GuestFile {
                    path: "/run/secrets/admin_token".into(),
                    owner: Some(FileOwner {
                        uid: 10001,
                        gid: 10001
                    }),
                    mode: Some(0o400),
                    read_only: true,
                },
                GuestFile {
                    path: "/etc/garage".into(),
                    owner: Some(FileOwner { uid: 0, gid: 0 }),
                    mode: None,
                    read_only: true,
                },
            ]
        );

        let config = sample_config(files.guest_files().to_vec());
        let mut buf = vec![];
        write(&mut buf, b"init", &config, &files.sources()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let entries = parse_entries(&buf);
        let config_entry = entries.iter().find(|e| e.name == INITRAMFS_CONFIG).unwrap();
        let written: GuestConfig = serde_json::from_slice(&config_entry.data).unwrap();
        assert_eq!(written, config);

        // The archive holds the host's content and bits as root's; init gives
        // the copies their owner and mode.
        let files: Vec<_> = entries
            .iter()
            .filter(|e| e.name.starts_with("arsonist/files/"))
            .map(|e| (e.name.as_str(), e.mode, e.uid, e.gid, e.data.as_slice()))
            .collect();
        assert_eq!(
            files,
            [
                (
                    "arsonist/files/0",
                    S_IFREG | 0o644,
                    0,
                    0,
                    b"s3cret".as_slice()
                ),
                ("arsonist/files/1", S_IFDIR | 0o750, 0, 0, b"".as_slice()),
                (
                    "arsonist/files/1/garage.toml",
                    S_IFREG | 0o640,
                    0,
                    0,
                    b"x = 1\n".as_slice()
                ),
            ]
        );
    }

    // [spec:ars:req:stack.files/test]
    #[test]
    fn unit_files_fail_when_missing_or_misshapen() {
        let dir = scratch_dir("unit-files-bad");
        std::fs::create_dir(dir.join("conf.d")).unwrap();

        let missing = ResolvedFiles::resolve(&[entry(dir.join("gone"), "/etc/gone", "0:0", None)])
            .unwrap_err();
        assert!(
            format!("{missing:#}")
                .contains(&format!("{} for /etc/gone", dir.join("gone").display())),
            "{missing:#}"
        );
        std::os::unix::fs::symlink("gone", dir.join("dangling")).unwrap();
        assert!(
            ResolvedFiles::resolve(&[entry(dir.join("dangling"), "/etc/x", "0:0", None)]).is_err()
        );
        assert!(
            ResolvedFiles::resolve(&[entry(dir.join("conf.d"), "/etc/x", "0:0", Some(0o700))])
                .is_err()
        );
        std::fs::write(dir.join("file"), "").unwrap();
        assert!(
            ResolvedFiles::resolve(&[entry(dir.join("file"), "/etc/x", "0:0", Some(0o10644))])
                .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
