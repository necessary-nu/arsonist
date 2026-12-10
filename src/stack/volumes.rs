//! A stack's volumes: ext4 images under `state_dir/stacks/<stack>/volumes/`,
//! in a store of their own that neither sandbox callers nor other stacks
//! can name.
//!
//! After making a volume the host only ever copies its bytes: it never
//! mounts, checks or reads the filesystem a guest wrote, which only the next
//! guest kernel parses.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::{MAX_POOL_NAME, valid_pool_name};
use crate::protocol::{VolumeOwner, VolumeRoot};
use crate::sandbox::volumes::{GuestVolume, VolumeInfo, VolumeLease, VolumeStore, volume_label};

use super::file::check_volume_size;
use super::{Unit, Volume, create_private_dir, stacks_dir};

/// Copies move this much at a time; holes and zero blocks are found
/// within it in [`ZERO_BLOCK`] steps.
const CHUNK: usize = 1 << 20;
const ZERO_BLOCK: usize = 4096;

/// A volume locked for one boot of a unit. Dropping it unlocks the volume.
pub struct AttachedVolume {
    pub lease: VolumeLease,
    /// What the guest's init needs to mount it and set up its root.
    pub guest: GuestVolume,
}

/// Where a volume's raw image goes, or comes from: a path, or a stream
/// such as standard output or input.
pub enum Endpoint<'a, S: ?Sized> {
    Path(&'a Path),
    Stream(&'a mut S),
}

// [spec:ars:req:stack.volumes]
pub struct StackVolumes {
    stack: String,
    stacks_dir: PathBuf,
    store: VolumeStore,
}

impl StackVolumes {
    // [spec:ars:req:stack.volumes]
    pub fn new(state_dir: &Path, stack: &str) -> Result<StackVolumes> {
        if !valid_pool_name(stack) {
            bail!(
                "{stack:?} is not a stack name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
            );
        }
        let stacks_dir = stacks_dir(state_dir);
        let store = VolumeStore::at(stacks_dir.join(stack).join("volumes"));
        Ok(StackVolumes {
            stack: stack.to_owned(),
            stacks_dir,
            store,
        })
    }

    pub fn dir(&self) -> &Path {
        self.store.root()
    }

    /// Locks every volume `unit` names, making a missing one at its size,
    /// for the whole of a boot; refuses if anything holds one already.
    // [spec:ars:req:stack.volumes]
    pub fn attach(&self, unit: &Unit) -> Result<Vec<AttachedVolume>> {
        self.attach_with(unit, crate::slot::make_ext4)
    }

    fn attach_with(
        &self,
        unit: &Unit,
        make: impl Fn(&Path, u64, &str) -> Result<()>,
    ) -> Result<Vec<AttachedVolume>> {
        if !unit.volumes.is_empty() {
            self.create_dirs()?;
        }
        unit.volumes
            .iter()
            .map(|volume| self.attach_one(volume, &make))
            .collect()
    }

    fn attach_one(
        &self,
        volume: &Volume,
        make: &impl Fn(&Path, u64, &str) -> Result<()>,
    ) -> Result<AttachedVolume> {
        let name = &volume.name;
        check_volume_size(volume.size.0).with_context(|| format!("volume {name}"))?;
        // Firecracker wants whole sectors; whole MiB keeps sizes readable.
        let bytes = volume.size.0.next_multiple_of(1 << 20);
        let label = volume_label(name);
        let lease = self
            .store
            .acquire_with(name, &label, |path| {
                make_whole(path, |temp| make(temp, bytes, &label))
            })
            .with_context(|| format!("stack {} volume {name}", self.stack))?;
        let guest = GuestVolume {
            label,
            guest_path: volume.guest.clone(),
            root: Some(VolumeRoot {
                owner: volume.owner.map_or(VolumeOwner::ImageUser, VolumeOwner::Id),
                mode: volume.mode,
            }),
        };
        Ok(AttachedVolume { lease, guest })
    }

    pub fn list(&self) -> Result<Vec<VolumeInfo>> {
        self.store.list()
    }

    /// Writes a volume's raw image to `to`: sparse to a regular file, every
    /// byte to anything else. Returns the image's length.
    // [spec:ars:req:stack.volumes.transfer]
    pub fn export(&self, name: &str, to: Endpoint<'_, dyn Write + '_>) -> Result<u64> {
        let lease = self.lock_existing(name)?;
        let image =
            File::open(&lease.path).with_context(|| format!("opening {}", lease.path.display()))?;
        match to {
            Endpoint::Path(path) => export_to_path(&image, path),
            Endpoint::Stream(out) => copy_every_byte(&image, out),
        }
    }

    /// Makes or replaces a volume from a raw image read from `from`, which
    /// goes to a sibling file with mode 0600 renamed into place, so that a
    /// failed import leaves the volume as it was. Returns the image's length.
    // [spec:ars:req:stack.volumes.transfer]
    pub fn import(&self, name: &str, from: Endpoint<'_, dyn Read + '_>) -> Result<u64> {
        check_volume_name(name)?;
        self.create_dirs()?;
        let lease = self.store.lock(name)?;
        let temp = temp_path(&lease.path);
        let len = match write_whole(&temp, from) {
            Ok(len) => len,
            Err(e) => {
                let _ = fs::remove_file(&temp);
                if !lease.path.exists() {
                    let _ = lease.delete();
                }
                let context = format!("importing stack {} volume {name}", self.stack);
                return Err(e.context(context));
            }
        };
        fs::rename(&temp, &lease.path)
            .with_context(|| format!("replacing {}", lease.path.display()))?;
        File::open(self.dir())?.sync_all()?;
        Ok(len)
    }

    /// Deletes a volume, returning whether it existed.
    // [spec:ars:req:stack.volumes.transfer]
    pub fn remove(&self, name: &str) -> Result<bool> {
        check_volume_name(name)?;
        if !exists(self.dir())? {
            return Ok(false);
        }
        let lease = self.store.lock(name)?;
        remove_if_present(&temp_path(&lease.path))?;
        lease.delete()
    }

    fn lock_existing(&self, name: &str) -> Result<VolumeLease> {
        check_volume_name(name)?;
        if !exists(&self.store.image_path(name))? {
            bail!("stack {} has no volume {name}", self.stack);
        }
        self.store.lock(name)
    }

    /// The stacks directory, the stack's and its volumes', which only root
    /// may enter.
    fn create_dirs(&self) -> Result<()> {
        let stack_dir = self.stacks_dir.join(&self.stack);
        for dir in [self.stacks_dir.as_path(), &stack_dir, self.dir()] {
            create_private_dir(dir)?;
        }
        Ok(())
    }
}

fn check_volume_name(name: &str) -> Result<()> {
    if !valid_pool_name(name) {
        bail!(
            "{name:?} is not a volume name: up to {MAX_POOL_NAME} lowercase letters, digits and single hyphens"
        );
    }
    Ok(())
}

/// Not a check of the filesystem, which the host never reads: an empty or
/// cut-off stream, such as a failed decryption's, is no disk image.
// [spec:ars:req:stack.volumes.transfer]
fn check_image_len(len: u64) -> Result<()> {
    if len == 0 || !len.is_multiple_of(512) {
        bail!("read {len} bytes, which is not a disk image of whole 512-byte sectors");
    }
    Ok(())
}

/// Makes the image at a sibling path and renames it into place, so that an
/// interrupted mkfs never leaves a volume the host would boot as made.
// [spec:ars:req:stack.volumes]
fn make_whole(path: &Path, make: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let temp = temp_path(path);
    let _ = fs::remove_file(&temp);
    let made = make(&temp).and_then(|()| {
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
        File::open(&temp)?.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    });
    if made.is_err() {
        let _ = fs::remove_file(&temp);
    }
    made
}

/// Holds an import or a new volume until it is whole. Volume names have no
/// dots, so it is never another volume's image or lock.
fn temp_path(image: &Path) -> PathBuf {
    image.with_extension("img.tmp")
}

fn exists(path: &Path) -> Result<bool> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("{}", path.display())),
    }
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

// [spec:ars:req:stack.volumes.transfer]
fn write_whole(temp: &Path, from: Endpoint<'_, dyn Read + '_>) -> Result<u64> {
    let _ = fs::remove_file(temp);
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)
        .with_context(|| format!("creating {}", temp.display()))?;
    let len = copy_into(from, &out)?;
    check_image_len(len)?;
    out.sync_all()
        .with_context(|| format!("writing {}", temp.display()))?;
    Ok(len)
}

// [spec:ars:req:stack.volumes.transfer]
fn export_to_path(image: &File, path: &Path) -> Result<u64> {
    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = out.metadata()?;
    let source = image.metadata()?;
    // Truncating first would destroy the image itself.
    if (meta.dev(), meta.ino()) == (source.dev(), source.ino()) {
        bail!("{} is the volume's own image", path.display());
    }
    if !meta.file_type().is_file() {
        return copy_every_byte(image, &mut out);
    }
    out.set_len(0)?;
    let len = copy_sparse(image, &out)?;
    out.sync_all()
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(len)
}

fn copy_into<R: Read + ?Sized>(from: Endpoint<'_, R>, out: &File) -> Result<u64> {
    match from {
        Endpoint::Path(path) => {
            let input = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            if input.metadata()?.file_type().is_file() {
                copy_sparse(&input, out)
            } else {
                copy_stream(&mut &input, out)
            }
        }
        Endpoint::Stream(input) => copy_stream(input, out),
    }
}

/// Copies `src` into `out`, which must be empty, through `src`'s data
/// regions only, leaving holes for its holes and its blocks of zeros.
// [spec:ars:req:stack.volumes.transfer]
fn copy_sparse(src: &File, out: &File) -> Result<u64> {
    let len = src.metadata()?.len();
    let mut buf = vec![0; CHUNK];
    let mut offset = 0;
    while let Some((start, end)) = data_region(src, offset, len)? {
        let mut at = start;
        while at < end {
            let n = (end - at).min(CHUNK as u64) as usize;
            src.read_exact_at(&mut buf[..n], at)?;
            write_skipping_zeros(out, &buf[..n], at)?;
            at += n as u64;
        }
        offset = end;
    }
    out.set_len(len)?;
    Ok(len)
}

/// Like [`copy_sparse`] for input that cannot seek, such as a pipe: only
/// blocks of zeros become holes.
// [spec:ars:req:stack.volumes.transfer]
fn copy_stream<R: Read + ?Sized>(src: &mut R, out: &File) -> Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut at = 0;
    loop {
        let n = fill(src, &mut buf)?;
        if n == 0 {
            break;
        }
        write_skipping_zeros(out, &buf[..n], at)?;
        at += n as u64;
    }
    out.set_len(at)?;
    Ok(at)
}

// [spec:ars:req:stack.volumes.transfer]
fn copy_every_byte<W: Write + ?Sized>(src: &File, out: &mut W) -> Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut at = 0;
    loop {
        let n = src.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        at += n as u64;
    }
    out.flush()?;
    Ok(at)
}

/// Reads until `buf` is full or the input ends, so that zero blocks stay
/// aligned however the input arrives.
fn fill<R: Read + ?Sized>(src: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match src.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// `out` must read as zeros wherever this writes nothing.
fn write_skipping_zeros(out: &File, buf: &[u8], at: u64) -> io::Result<()> {
    let mut run = None;
    for (i, block) in buf.chunks(ZERO_BLOCK).enumerate() {
        let start = i * ZERO_BLOCK;
        match (block.iter().all(|&b| b == 0), run) {
            (false, None) => run = Some(start),
            (true, Some(from)) => {
                out.write_all_at(&buf[from..start], at + from as u64)?;
                run = None;
            }
            _ => {}
        }
    }
    if let Some(from) = run {
        out.write_all_at(&buf[from..], at + from as u64)?;
    }
    Ok(())
}

/// The next stretch of `file` from `offset` that may hold data, below
/// `len`, or None past the last.
fn data_region(file: &File, offset: u64, len: u64) -> io::Result<Option<(u64, u64)>> {
    if offset >= len {
        return Ok(None);
    }
    let seek = |from: u64, whence| {
        // SAFETY: lseek on a descriptor `file` owns; the offset is only
        // read back, as reads and writes here are positional.
        let at = unsafe { libc::lseek(file.as_raw_fd(), from as libc::off_t, whence) };
        if at < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(at as u64)
        }
    };
    let start = match seek(offset, libc::SEEK_DATA) {
        Ok(start) => start,
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => return Ok(None),
        // A filesystem without SEEK_DATA: all of it may be data.
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return Ok(Some((offset, len))),
        Err(e) => return Err(e),
    };
    if start >= len {
        return Ok(None);
    }
    // At least one byte, so that a file changing under the copy cannot
    // stall it.
    let end = seek(start, libc::SEEK_HOLE)?;
    Ok(Some((start, end.clamp(start + 1, len))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::FileOwner;
    use crate::stack::Stack;
    use crate::stack::testing::{DIGEST, temp_dir};

    fn unit(volumes: &str) -> Unit {
        let text =
            format!("name = \"s\"\n[services.a]\nimage = \"x@{DIGEST}\"\nvolumes = [{volumes}]\n");
        let stack = Stack::parse(&text, Path::new("/stack.toml")).unwrap();
        stack.services["a"].clone()
    }

    /// Stands in for mkfs.ext4, which is on root's PATH only.
    fn fake_ext4(path: &Path, bytes: u64, label: &str) -> Result<()> {
        let file = File::create(path)?;
        file.set_len(bytes)?;
        file.write_all_at(label.as_bytes(), 1144)?;
        Ok(())
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn allocated(path: &Path) -> u64 {
        fs::metadata(path).unwrap().blocks() * 512
    }

    fn refusal<T>(result: Result<T>) -> String {
        format!("{:#}", result.err().expect("refused"))
    }

    // [spec:ars:req:stack.volumes/test]
    // [spec:ars:req:stack.volumes.transfer/test]
    #[test]
    fn volumes_are_private_and_locked_per_boot() {
        let state = temp_dir("volumes-attach");
        let unit = unit(
            r#"{ name = "data", guest = "/var/data", size = "20.5M" },
               { name = "state", guest = "/var/lib/app", owner = "10001:10002", mode = 0o750 }"#,
        );
        let volumes = StackVolumes::new(&state, "cicada").unwrap();
        let attached = volumes.attach_with(&unit, fake_ext4).unwrap();
        let dir = state.join("stacks/cicada/volumes");
        assert_eq!(volumes.dir(), dir);
        for private in [
            state.join("stacks"),
            state.join("stacks/cicada"),
            dir.clone(),
        ] {
            assert_eq!(mode(&private), 0o700, "{}", private.display());
        }
        let [data, app] = &attached[..] else {
            panic!("two volumes")
        };
        assert_eq!(data.lease.path, dir.join("data.img"));
        assert_eq!(fs::metadata(&data.lease.path).unwrap().len(), 21 << 20);
        assert_eq!(fs::metadata(&app.lease.path).unwrap().len(), 1 << 30);
        for name in ["data.img", "data.lock", "state.img", "state.lock"] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        assert!(!dir.join("data.img.tmp").exists());
        assert_eq!(
            data.guest,
            GuestVolume {
                label: volume_label("data"),
                guest_path: "/var/data".into(),
                root: Some(VolumeRoot {
                    owner: VolumeOwner::ImageUser,
                    mode: 0o700
                }),
            }
        );
        let owner = FileOwner {
            uid: 10001,
            gid: 10002,
        };
        assert_eq!(
            app.guest.root,
            Some(VolumeRoot {
                owner: VolumeOwner::Id(owner),
                mode: 0o750
            })
        );

        assert!(refusal(volumes.attach_with(&unit, fake_ext4)).contains("in use"));
        let mut sink = Vec::new();
        assert!(refusal(volumes.export("data", Endpoint::Stream(&mut sink))).contains("in use"));
        let mut image = &[1u8; 512][..];
        assert!(refusal(volumes.import("data", Endpoint::Stream(&mut image))).contains("in use"));
        assert!(refusal(volumes.remove("data")).contains("in use"));

        let other = StackVolumes::new(&state, "other").unwrap();
        let theirs = other.attach_with(&unit, fake_ext4).unwrap();
        assert_eq!(
            theirs[0].lease.path,
            state.join("stacks/other/volumes/data.img")
        );
        assert!(VolumeStore::new(&state).list().unwrap().is_empty());

        let listed = |v: &StackVolumes| -> Vec<(String, u64, bool)> {
            let list = v.list().unwrap();
            list.into_iter()
                .map(|i| (i.name, i.bytes, i.locked))
                .collect()
        };
        assert_eq!(
            listed(&volumes),
            [
                ("data".into(), 21 << 20, true),
                ("state".into(), 1 << 30, true)
            ]
        );
        fs::write(&data.lease.path, b"written by a guest").unwrap();
        drop(attached);
        assert!(listed(&volumes).iter().all(|(_, _, locked)| !locked));
        let again = volumes
            .attach_with(&unit, |_, _, _| panic!("an existing volume is made again"))
            .unwrap();
        assert_eq!(
            fs::read(&again[0].lease.path).unwrap(),
            b"written by a guest"
        );
        fs::remove_dir_all(&state).unwrap();
    }

    // [spec:ars:req:stack.volumes/test]
    #[test]
    fn a_failed_make_leaves_no_volume() {
        let state = temp_dir("volumes-make");
        let unit = unit(r#"{ name = "data", guest = "/data" }"#);
        let volumes = StackVolumes::new(&state, "s").unwrap();
        let failed = volumes.attach_with(&unit, |path, bytes, label| {
            fake_ext4(path, bytes, label)?;
            bail!("mkfs.ext4 was killed")
        });
        assert!(refusal(failed).contains("killed"));
        let dir = volumes.dir();
        assert!(!dir.join("data.img").exists() && !dir.join("data.img.tmp").exists());
        assert!(StackVolumes::new(&state, "../x").is_err());
        assert!(volumes.remove("../x").is_err());
        fs::remove_dir_all(&state).unwrap();
    }

    /// A 64 MiB image with a few short stretches of data, one block of
    /// written zeros and holes elsewhere.
    fn sparse_image(path: &Path) -> Vec<u8> {
        let file = File::create(path).unwrap();
        file.set_len(64 << 20).unwrap();
        file.write_all_at(b"superblock", 1024).unwrap();
        file.write_all_at(&[7; 10_000], (5 << 20) + 123).unwrap();
        file.write_all_at(&[0; 8192], 10 << 20).unwrap();
        file.write_all_at(b"tail", (64 << 20) - 4).unwrap();
        fs::read(path).unwrap()
    }

    // [spec:ars:req:stack.volumes.transfer/test]
    #[test]
    fn transfers_keep_holes_and_replace_whole() {
        let state = temp_dir("volumes-transfer");
        let volumes = StackVolumes::new(&state, "cicada").unwrap();
        let backup = state.join("backup.img");
        let original = sparse_image(&backup);
        let len = original.len() as u64;
        let sparse = |path: &Path| {
            assert_eq!(fs::read(path).unwrap(), original, "{}", path.display());
            assert!(allocated(path) < 8 << 20, "{}", path.display());
            assert_eq!(mode(path), 0o600, "{}", path.display());
        };

        assert_eq!(
            volumes.import("fdb-data", Endpoint::Path(&backup)).unwrap(),
            len
        );
        let image = volumes.dir().join("fdb-data.img");
        sparse(&image);
        assert!(!volumes.dir().join("fdb-data.img.tmp").exists());

        let exported = state.join("exported.img");
        assert_eq!(
            volumes
                .export("fdb-data", Endpoint::Path(&exported))
                .unwrap(),
            len
        );
        sparse(&exported);
        let null = Endpoint::Path(Path::new("/dev/null"));
        assert_eq!(volumes.export("fdb-data", null).unwrap(), len);

        let mut piped = Vec::new();
        assert_eq!(
            volumes
                .export("fdb-data", Endpoint::Stream(&mut piped))
                .unwrap(),
            len
        );
        assert_eq!(piped, original);
        let mut from_pipe = piped.as_slice();
        assert_eq!(
            volumes
                .import("garage-meta", Endpoint::Stream(&mut from_pipe))
                .unwrap(),
            len
        );
        sparse(&volumes.dir().join("garage-meta.img"));

        for bad in [&b""[..], &[1; 1000][..]] {
            let mut bad = bad;
            let e = refusal(volumes.import("fdb-data", Endpoint::Stream(&mut bad)));
            assert!(e.contains("not a disk image"), "{e}");
        }
        assert!(
            volumes
                .import("fdb-data", Endpoint::Path(&state.join("gone")))
                .is_err()
        );
        assert!(
            volumes
                .import("new", Endpoint::Path(&state.join("gone")))
                .is_err()
        );
        assert!(!volumes.dir().join("new.lock").exists());
        assert!(refusal(volumes.export("fdb-data", Endpoint::Path(&image))).contains("own image"));
        sparse(&image);
        assert!(!volumes.dir().join("fdb-data.img.tmp").exists());
        let missing = refusal(volumes.export("fdb", Endpoint::Path(&exported)));
        assert!(
            missing.contains("stack cicada has no volume fdb"),
            "{missing}"
        );

        assert!(volumes.remove("fdb-data").unwrap());
        assert!(!volumes.remove("fdb-data").unwrap());
        assert!(!image.exists() && !volumes.dir().join("fdb-data.lock").exists());
        let left: Vec<_> = volumes
            .list()
            .unwrap()
            .into_iter()
            .map(|v| v.name)
            .collect();
        assert_eq!(left, ["garage-meta"]);
        fs::remove_dir_all(&state).unwrap();
    }
}
