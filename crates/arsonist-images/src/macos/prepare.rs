//! `arsonist images prepare-macos`: from a Tart VM, the directory `images
//! import` takes, with this `arsonist` installed on a clone of the VM's disk
//! as the guest's bootstrap. Only the orchestration needs a Mac; what it
//! decides from the tools' output is plain code, tested everywhere.
#![cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    allow(dead_code)
)]

use std::{
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use super::Metadata;

/// The launch agent's label, and its plist's name.
pub const LAUNCH_AGENT: &str = "nu.necessary.arsonist.guest";
/// Directories a host file may be installed under: the Data volume's own,
/// which macOS firmlinks into the sealed system volume's tree. Anything
/// else would land on the Data volume where the guest never looks.
const DATA_ROOTS: [&str; 5] = ["/Users", "/Applications", "/Library", "/opt", "/usr/local"];

pub struct Prepare<'a> {
    /// The Tart VM's directory, `~/.tart/vms/<name>`. Only read.
    pub tart_vm: &'a Path,
    /// Made by preparation, so it must not exist yet.
    pub out: &'a Path,
    /// The image's user, who must log in automatically.
    pub user: &'a str,
    /// The binary to install as the guest's `arsonist`, which must be the
    /// host's own build.
    pub arsonist: &'a Path,
    pub installs: &'a [Install],
}

/// `HOST_PATH=GUEST_PATH`: a host file or directory to copy onto the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    pub host: PathBuf,
    pub guest: GuestPath,
}

/// An absolute path inside the macOS guest, below one of [`DATA_ROOTS`].
/// It is a `/`-separated string rather than a [`Path`], whose separator is
/// the host's: on Windows a joined `Path` would put `\` into the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestPath(String);

impl GuestPath {
    /// Never empty, `.` or `..`.
    fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').skip(1)
    }

    /// `self/relative`, for `relative` made of known-good components.
    fn join(&self, relative: &str) -> GuestPath {
        GuestPath(format!("{}/{relative}", self.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Where the path is on the guest's Data volume mounted at `mount`.
    fn on_volume(&self, mount: &Path) -> PathBuf {
        let mut path = mount.to_path_buf();
        path.extend(self.components());
        path
    }
}

impl FromStr for GuestPath {
    type Err = anyhow::Error;

    // [spec:ars:req:crabapple.images.prepare+1]
    fn from_str(text: &str) -> Result<Self> {
        let rest = text
            .strip_prefix('/')
            .with_context(|| format!("{text}: a guest path must be absolute"))?;
        let components: Vec<&str> = rest.split('/').collect();
        ensure!(
            components
                .iter()
                .all(|c| !c.is_empty() && *c != "." && *c != ".." && !c.contains('\0')),
            "{text}: a guest path must not contain empty, . or .. components"
        );
        ensure!(
            DATA_ROOTS.iter().any(|root| {
                let root: Vec<&str> = root[1..].split('/').collect();
                components.len() > root.len() && components.starts_with(&root)
            }),
            "{text}: a guest path must be below {}",
            DATA_ROOTS.join(", ")
        );
        Ok(GuestPath(text.to_owned()))
    }
}

impl fmt::Display for GuestPath {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Install {
    type Err = anyhow::Error;

    // [spec:ars:req:crabapple.images.prepare+1]
    fn from_str(text: &str) -> Result<Self> {
        let (host, guest) = text
            .split_once('=')
            .with_context(|| format!("{text}: expected HOST_PATH=GUEST_PATH"))?;
        ensure!(!host.is_empty(), "{text}: the host path is empty");
        Ok(Install {
            host: host.into(),
            guest: guest.parse()?,
        })
    }
}

/// A short user name as macOS makes them, so it is one path component and
/// needs no escaping.
// [spec:ars:req:crabapple.images.prepare+1]
fn check_user(user: &str) -> Result<()> {
    ensure!(
        !user.is_empty()
            && !user.starts_with(['.', '-'])
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
        "{user:?} is not a macOS short user name"
    );
    Ok(())
}

/// `macos.json` from a Tart VM's `config.json`.
// [spec:ars:req:crabapple.images.prepare+1]
fn tart_metadata(config: &[u8]) -> Result<Metadata> {
    let config: Value = serde_json::from_slice(config).context("invalid Tart config.json")?;
    if let Some(os) = config["os"].as_str() {
        ensure!(os == "darwin", "the Tart VM runs {os}, not macOS");
    }
    let model = config["hardwareModel"]
        .as_str()
        .context("Tart's config.json has no hardwareModel, so the VM is not macOS")?;
    Metadata::parse(&serde_json::to_vec(
        &serde_json::json!({ "hardware_model": model }),
    )?)
}

/// From `hdiutil attach -plist`: the whole disk, which detaching takes, and
/// every device of the attachment.
// [spec:ars:req:crabapple.images.prepare.mount]
fn attached_devices(attach: &Value) -> Result<(String, Vec<String>)> {
    let devices: Vec<String> = attach["system-entities"]
        .as_array()
        .context("hdiutil attached nothing")?
        .iter()
        .filter_map(|e| e["dev-entry"].as_str())
        .map(|d| d.trim_start_matches("/dev/").to_owned())
        .collect();
    let whole = devices
        .iter()
        .min_by_key(|d| d.len())
        .context("hdiutil attached no device")?
        .clone();
    ensure!(
        devices
            .iter()
            .all(|d| d == &whole || d.starts_with(&format!("{whole}s"))),
        "hdiutil attached more than one disk: {}",
        devices.join(", ")
    );
    Ok((whole, devices))
}

/// From `diskutil apfs list -plist`: the Data volume of the APFS container
/// stored on `devices`, the attachment's. The host's own Data volume is in
/// another container, so it is never a candidate.
// [spec:ars:req:crabapple.images.prepare.mount]
fn data_volume(apfs: &Value, devices: &[String]) -> Result<String> {
    let ours = |container: &&Value| {
        container["PhysicalStores"]
            .as_array()
            .is_some_and(|stores| {
                stores.iter().any(|s| {
                    s["DeviceIdentifier"]
                        .as_str()
                        .is_some_and(|d| devices.iter().any(|ours| ours == d))
                })
            })
    };
    let candidates: Vec<String> = apfs["Containers"]
        .as_array()
        .context("diskutil lists no APFS containers")?
        .iter()
        .filter(ours)
        .flat_map(|c| c["Volumes"].as_array().cloned().unwrap_or_default())
        .filter(|v| {
            v["Roles"]
                .as_array()
                .is_some_and(|r| r.iter().any(|r| r == "Data"))
        })
        .filter_map(|v| v["DeviceIdentifier"].as_str().map(String::from))
        .collect();
    match &candidates[..] {
        [data] => Ok(data.clone()),
        [] => bail!("the disk has no APFS Data volume"),
        _ => bail!(
            "the disk has several Data volumes: {}",
            candidates.join(", ")
        ),
    }
}

/// From `diskutil info -plist` of the mount point: it is `data`, and file
/// owners on it are real, so what is installed belongs to the guest's
/// users rather than to whoever mounted it.
// [spec:ars:req:crabapple.images.prepare.mount]
fn check_mounted(info: &Value, data: &str) -> Result<()> {
    ensure!(
        info["DeviceIdentifier"].as_str() == Some(data),
        "mounted {:?}, not {data}",
        info["DeviceIdentifier"]
    );
    ensure!(
        info["GlobalPermissionsEnabled"].as_bool() == Some(true),
        "{data} is mounted without ownership"
    );
    Ok(())
}

/// The launch agent that starts the guest's bootstrap at login, as an XML
/// property list.
// [spec:ars:req:crabapple.images.prepare+1]
fn launch_agent(guest_dir: &GuestPath) -> String {
    let escape = |path: GuestPath| {
        path.as_str()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let program = escape(guest_dir.join("arsonist"));
    let log = escape(guest_dir.join("guest.log"));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LAUNCH_AGENT}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{program}</string>
		<string>macos-guest</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>{log}</string>
	<key>StandardOutPath</key>
	<string>{log}</string>
</dict>
</plist>
"#
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use mac::prepare;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod mac {
    use std::{
        fs::{self, File, OpenOptions},
        io,
        os::{
            fd::AsRawFd,
            unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, lchown},
        },
    };

    use super::*;
    use crate::macos::{DISK_FILE, METADATA_FILE, NVRAM_FILE, import::clone_or_copy};
    use arsonist_base::cmd::Cmd;
    use arsonist_base::{info, warn};

    /// Make `prepare.out` from `prepare.tart_vm`, removing it again if
    /// that fails while the disk is not attached.
    // [spec:ars:req:crabapple.images.prepare+1]
    pub fn prepare(prepare: &Prepare) -> Result<()> {
        check_user(prepare.user)?;
        ensure!(
            prepare.arsonist.is_file(),
            "{} is not a file",
            prepare.arsonist.display()
        );
        for install in prepare.installs {
            fs::metadata(&install.host).with_context(|| format!("{}", install.host.display()))?;
        }
        let tart_config = prepare.tart_vm.join("config.json");
        let metadata = tart_metadata(
            &fs::read(&tart_config).with_context(|| format!("{}", tart_config.display()))?,
        )?;
        if let Some(pid) = running(&tart_config)? {
            bail!(
                "the Tart VM is running (process {pid} holds {}); stop it first",
                tart_config.display()
            );
        }
        fs::create_dir(prepare.out)
            .with_context(|| format!("{} must not exist yet", prepare.out.display()))?;
        // diskutil hands the mount point to diskarbitrationd, which does not
        // share this process's working directory.
        let out = fs::canonicalize(prepare.out)?;
        let prepare = Prepare {
            out: &out,
            ..*prepare
        };
        let mut attached = false;
        let result = make(&prepare, &metadata, &mut attached);
        if result.is_err() {
            if attached {
                warn!(
                    "{} is still attached, so {} was left in place",
                    out.join(DISK_FILE).display(),
                    out.display()
                );
            } else {
                let _ = fs::remove_dir_all(&out);
            }
        }
        result
    }

    /// The process holding Tart's lock on the VM's `config.json`, which it
    /// holds while the VM runs. A running VM's disk would be copied
    /// mid-write.
    fn running(config: &Path) -> Result<Option<libc::pid_t>> {
        let file = File::open(config)?;
        let mut lock = libc::flock {
            l_start: 0,
            l_len: 0,
            l_pid: 0,
            l_type: libc::F_WRLCK,
            l_whence: libc::SEEK_SET as libc::c_short,
        };
        // SAFETY: F_GETLK only fills in `lock`, which outlives the call.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) } != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("checking {}'s lock", config.display()));
        }
        Ok((lock.l_type != libc::F_UNLCK).then_some(lock.l_pid))
    }

    fn plist(xml: String) -> Result<Value> {
        let json = Cmd::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-", "-"])
            .stdin(xml)
            .run()?
            .stdout;
        Ok(serde_json::from_str(&json)?)
    }

    /// `attached` tells the caller whether the disk is attached when this
    /// returns, which it is only if detaching failed.
    // [spec:ars:req:crabapple.images.prepare+1]
    // [spec:ars:req:crabapple.images.prepare.mount]
    fn make(prepare: &Prepare, metadata: &Metadata, attached: &mut bool) -> Result<()> {
        for name in [DISK_FILE, NVRAM_FILE] {
            clone_or_copy(&prepare.tart_vm.join(name), &prepare.out.join(name))?;
        }
        fs::write(
            prepare.out.join(METADATA_FILE),
            serde_json::to_vec(metadata)?,
        )?;
        let attach = Cmd::new("/usr/bin/hdiutil")
            .args(["attach", "-nomount", "-noverify", "-noautofsck", "-plist"])
            .arg(prepare.out.join(DISK_FILE))
            .run()?;
        *attached = true;
        let (whole, devices) = attached_devices(&plist(attach.stdout)?)?;
        let installed = (|| -> Result<()> {
            let apfs = plist(
                Cmd::new("/usr/sbin/diskutil")
                    .args(["apfs", "list", "-plist"])
                    .run()?
                    .stdout,
            )?;
            let data = data_volume(&apfs, &devices)?;
            let mount = prepare.out.join("data");
            fs::create_dir(&mount)?;
            Cmd::new("/usr/sbin/diskutil")
                .args(["mount", "-mountOptions", "owners", "-mountPoint"])
                .arg(&mount)
                .arg(&data)
                .run()?;
            let result = (|| -> Result<()> {
                check_mounted(
                    &plist(
                        Cmd::new("/usr/sbin/diskutil")
                            .args(["info", "-plist"])
                            .arg(&mount)
                            .run()?
                            .stdout,
                    )?,
                    &data,
                )?;
                install(prepare, &mount)
            })();
            let unmounted = Cmd::new("/usr/sbin/diskutil")
                .arg("unmount")
                .arg(&mount)
                .run();
            result?;
            unmounted?;
            fs::remove_dir(&mount)?;
            Ok(())
        })();
        let device = format!("/dev/{whole}");
        let detached = Cmd::new("/usr/bin/hdiutil")
            .arg("detach")
            .arg(&device)
            .run()
            .or_else(|_| {
                Cmd::new("/usr/bin/hdiutil")
                    .args(["detach", "-force"])
                    .arg(&device)
                    .run()
            });
        if detached.is_ok() {
            *attached = false;
        }
        installed?;
        detached?;
        Ok(())
    }

    // [spec:ars:req:crabapple.images.prepare+1]
    fn install(prepare: &Prepare, mount: &Path) -> Result<()> {
        let home: GuestPath = format!("/Users/{}", prepare.user).parse()?;
        ensure!(
            fs::symlink_metadata(home.on_volume(mount)).is_ok_and(|m| m.is_dir()),
            "the image has no {home}"
        );
        let login_window: GuestPath = "/Library/Preferences/com.apple.loginwindow.plist".parse()?;
        let autologin = Cmd::new("/usr/bin/plutil")
            .args(["-extract", "autoLoginUser", "raw", "-o", "-"])
            .arg(login_window.on_volume(mount))
            .run();
        match autologin {
            Ok(out) if out.stdout.trim() == prepare.user => {}
            Ok(out) => warn!(
                "the image logs {} in automatically, not {}, whose launch agent runs only at login",
                out.stdout.trim(),
                prepare.user
            ),
            Err(_) => warn!(
                "the image logs nobody in automatically; {}'s launch agent runs only at login",
                prepare.user
            ),
        }
        let guest_dir = home.join(".arsonist");
        let guest_arsonist = guest_dir.join("arsonist");
        copy_in(mount, prepare.arsonist, &guest_arsonist)?;
        fs::set_permissions(
            guest_arsonist.on_volume(mount),
            fs::Permissions::from_mode(0o755),
        )?;
        let agent = home.join(&format!("Library/LaunchAgents/{LAUNCH_AGENT}.plist"));
        let target = agent.on_volume(mount);
        make_parents(mount, &target)?;
        write_file(
            &target,
            &mut launch_agent(&guest_dir).as_bytes(),
            0o644,
            owner(target.parent().unwrap())?,
        )?;
        Cmd::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&target)
            .run()?;
        for install in prepare.installs {
            copy_in(mount, &install.host, &install.guest)?;
            info!("installed {} at {}", install.host.display(), install.guest);
        }
        Ok(())
    }

    fn owner(path: &Path) -> Result<(u32, u32)> {
        let metadata = fs::symlink_metadata(path).with_context(|| format!("{}", path.display()))?;
        Ok((metadata.uid(), metadata.gid()))
    }

    fn chown(path: &Path, (uid, gid): (u32, u32)) -> Result<()> {
        lchown(path, Some(uid), Some(gid))
            .with_context(|| format!("giving {} to {uid}:{gid}; run as root", path.display()))
    }

    /// Make `target`'s missing parents below `mount`, each owned as the
    /// directory it is made in. A symlink on the way is refused: an absolute
    /// one resolves against the host's root, off the image.
    fn make_parents(mount: &Path, target: &Path) -> Result<()> {
        let relative = target.strip_prefix(mount)?;
        let mut path = mount.to_path_buf();
        for component in relative.parent().into_iter().flat_map(Path::components) {
            let parent_owner = owner(&path)?;
            path.push(component);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => bail!("{} on the image is not a directory", path.display()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::DirBuilder::new().mode(0o755).create(&path)?;
                    chown(&path, parent_owner)?;
                }
                Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
            }
        }
        Ok(())
    }

    /// Copy the host's `host`, a file or a directory tree, to `guest` on
    /// the image mounted at `mount`.
    // [spec:ars:req:crabapple.images.prepare+1]
    fn copy_in(mount: &Path, host: &Path, guest: &GuestPath) -> Result<()> {
        let target = guest.on_volume(mount);
        make_parents(mount, &target)?;
        let metadata = fs::metadata(host).with_context(|| format!("{}", host.display()))?;
        copy_entry(host, &metadata, &target)
    }

    fn copy_entry(host: &Path, metadata: &fs::Metadata, target: &Path) -> Result<()> {
        let parent_owner = owner(target.parent().context("no parent")?)?;
        let mode = metadata.permissions().mode() & 0o7777;
        if metadata.is_dir() {
            match fs::symlink_metadata(target) {
                Ok(existing) if existing.is_dir() => {}
                Ok(_) => bail!("{} on the image is not a directory", target.display()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::DirBuilder::new().mode(0o700).create(target)?;
                    chown(target, parent_owner)?;
                    fs::set_permissions(target, fs::Permissions::from_mode(mode))?;
                }
                Err(e) => return Err(e).with_context(|| format!("{}", target.display())),
            }
            for entry in fs::read_dir(host)? {
                let entry = entry?;
                copy_entry(
                    &entry.path(),
                    &fs::symlink_metadata(entry.path())?,
                    &target.join(entry.file_name()),
                )?;
            }
            Ok(())
        } else if metadata.is_file() {
            let mut source = File::open(host).with_context(|| format!("{}", host.display()))?;
            write_file(target, &mut source, mode, parent_owner)
        } else if metadata.file_type().is_symlink() {
            remove_file(target)?;
            std::os::unix::fs::symlink(fs::read_link(host)?, target)?;
            chown(target, parent_owner)
        } else {
            bail!("{} is not a file, directory or symlink", host.display())
        }
    }

    fn remove_file(target: &Path) -> Result<()> {
        match fs::symlink_metadata(target) {
            Ok(existing) if existing.is_dir() => {
                bail!("{} on the image is a directory", target.display())
            }
            Ok(_) => Ok(fs::remove_file(target)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("{}", target.display())),
        }
    }

    /// Replace `target` with a new file, never writing through a symlink.
    fn write_file(
        target: &Path,
        contents: &mut dyn io::Read,
        mode: u32,
        owner: (u32, u32),
    ) -> Result<()> {
        remove_file(target)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(target)
            .with_context(|| format!("{}", target.display()))?;
        io::copy(contents, &mut file)?;
        file.sync_all()?;
        drop(file);
        chown(target, owner)?;
        fs::set_permissions(target, fs::Permissions::from_mode(mode))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    // [spec:ars:req:crabapple.images.prepare+1/test]
    #[test]
    fn installs_land_only_on_the_data_volume() {
        let install: Install = "/opt/cicada/bin/deno=/usr/local/bin/deno".parse().unwrap();
        assert_eq!(install.host, Path::new("/opt/cicada/bin/deno"));
        assert_eq!(install.guest.as_str(), "/usr/local/bin/deno");
        let agent: GuestPath = "/Users/admin/.cicada/cicada-agent".parse().unwrap();
        let mount = Path::new("mnt");
        assert_eq!(
            agent.on_volume(mount),
            mount
                .join("Users")
                .join("admin")
                .join(".cicada")
                .join("cicada-agent")
        );
        assert_eq!(
            agent.join("bin/deno").as_str(),
            "/Users/admin/.cicada/cicada-agent/bin/deno"
        );
        for bad in [
            "deno",
            "=/usr/local/bin/deno",
            "deno=usr/local/bin/deno",
            "deno=/usr/bin/deno",
            "deno=/System/deno",
            "deno=/usr/local",
            "deno=/Users",
            "deno=/usr/local/../bin/deno",
            "deno=/usr/local/./bin/deno",
            "deno=/usr/local//deno",
            "deno=/usr/local/bin/",
            "deno=/usr/localfoo/deno",
            "deno=\\usr\\local\\bin\\deno",
        ] {
            assert!(bad.parse::<Install>().is_err(), "{bad}");
        }
        check_user("admin").unwrap();
        check_user("ci_user.2").unwrap();
        for bad in ["", "..", "a/b", "-x", "admin user", "ädmin"] {
            assert!(check_user(bad).is_err(), "{bad:?}");
        }
    }

    // [spec:ars:req:crabapple.images.prepare+1/test]
    #[test]
    fn tart_configs_give_the_hardware_model() {
        let config = json!({
            "version": 1, "os": "darwin", "arch": "arm64",
            "hardwareModel": "YnBsaXN0MDA=", "cpuCount": 4,
        });
        assert_eq!(
            tart_metadata(&serde_json::to_vec(&config).unwrap()).unwrap(),
            Metadata {
                hardware_model: "YnBsaXN0MDA=".into()
            }
        );
        let linux = json!({ "version": 1, "os": "linux", "arch": "arm64" });
        let error = tart_metadata(&serde_json::to_vec(&linux).unwrap()).unwrap_err();
        assert!(format!("{error:#}").contains("not macOS"), "{error:#}");
        assert!(tart_metadata(br#"{"version":1}"#).is_err());
        assert!(tart_metadata(br#"{"hardwareModel":"!"}"#).is_err());
    }

    // [spec:ars:req:crabapple.images.prepare.mount/test]
    #[test]
    fn only_the_attached_disks_data_volume_is_mounted() {
        let attach = json!({ "system-entities": [
            { "dev-entry": "/dev/disk4", "content-hint": "GUID_partition_scheme" },
            { "dev-entry": "/dev/disk4s1", "content-hint": "Apple_APFS_ISC" },
            { "dev-entry": "/dev/disk4s2", "content-hint": "Apple_APFS" },
            { "content-hint": "EFI" },
        ]});
        let (whole, devices) = attached_devices(&attach).unwrap();
        assert_eq!(whole, "disk4");
        assert_eq!(devices, ["disk4", "disk4s1", "disk4s2"]);
        assert!(attached_devices(&json!({ "system-entities": [] })).is_err());
        assert!(
            attached_devices(&json!({ "system-entities": [
                { "dev-entry": "/dev/disk4" }, { "dev-entry": "/dev/disk5s1" }
            ]}))
            .is_err()
        );

        let container = |store: &str, volumes: Value| json!({ "PhysicalStores": [{ "DeviceIdentifier": store }], "Volumes": volumes });
        let host = container(
            "disk0s2",
            json!([
                { "DeviceIdentifier": "disk3s1", "Roles": ["System"] },
                { "DeviceIdentifier": "disk3s5", "Roles": ["Data"] },
            ]),
        );
        let image = container(
            "disk4s2",
            json!([
                { "DeviceIdentifier": "disk5s1", "Roles": ["System"] },
                { "DeviceIdentifier": "disk5s5", "Roles": ["Data"] },
            ]),
        );
        let apfs = json!({ "Containers": [host.clone(), image.clone()] });
        assert_eq!(data_volume(&apfs, &devices).unwrap(), "disk5s5");
        // The host's Data volume is never taken for the image's.
        let alone = json!({ "Containers": [host.clone()] });
        assert!(data_volume(&alone, &devices).is_err());
        let doubled = json!({ "Containers": [host, image.clone(), image] });
        assert!(data_volume(&doubled, &devices).is_err());

        let info = |device: &str, owners: bool| json!({ "DeviceIdentifier": device, "GlobalPermissionsEnabled": owners });
        check_mounted(&info("disk5s5", true), "disk5s5").unwrap();
        assert!(check_mounted(&info("disk5s5", false), "disk5s5").is_err());
        assert!(check_mounted(&info("disk3s5", true), "disk5s5").is_err());
        assert!(check_mounted(&json!({ "DeviceIdentifier": "disk5s5" }), "disk5s5").is_err());
    }

    // [spec:ars:req:crabapple.images.prepare+1/test]
    #[test]
    fn launch_agent_runs_the_guest_bootstrap_at_login() {
        let plist = launch_agent(&"/Users/admin/.arsonist".parse().unwrap());
        assert!(plist.contains(&format!("<string>{LAUNCH_AGENT}</string>")));
        assert!(plist.contains(
            "<array>\n\t\t<string>/Users/admin/.arsonist/arsonist</string>\n\t\t<string>macos-guest</string>\n\t</array>"
        ));
        assert!(plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(plist.contains("<string>/Users/admin/.arsonist/guest.log</string>"));
        assert!(launch_agent(&"/Users/a&b".parse().unwrap()).contains("/Users/a&amp;b/arsonist"));
    }
}
