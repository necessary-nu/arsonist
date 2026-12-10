//! The Linux guests' init, `arsonist-init`: where the host finds it, and
//! what it checks before booting it. The guest boots it from an initramfs
//! that holds nothing else, so it must not need a dynamic loader or libc,
//! and it must read the boot's configuration as this arsonist writes it.

use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use arsonist_boot::{BOOT_PROTOCOL_VERSION, boot_protocol_of};

/// The init's file name, which the host looks for beside its own executable.
pub const INIT_NAME: &str = "arsonist-init";

/// The `arsonist-init` this arsonist was built with, for `arsonist setup`
/// to install, when the build named one in `ARSONIST_INIT` as release
/// builds do.
#[cfg(arsonist_embedded_init)]
pub const BUILT_WITH_INIT: Option<&[u8]> =
    Some(include_bytes!(concat!(env!("OUT_DIR"), "/arsonist-init")));
#[cfg(not(arsonist_embedded_init))]
pub const BUILT_WITH_INIT: Option<&[u8]> = None;

const PT_INTERP: u32 = 3;

/// Whether a 64-bit little-endian ELF executable names a dynamic loader.
pub fn needs_interpreter(elf: &[u8]) -> Result<bool> {
    if elf.len() < 64 || &elf[..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        bail!("not a 64-bit little-endian ELF file");
    }
    let u16_at = |o: usize| u16::from_le_bytes([elf[o], elf[o + 1]]) as usize;
    let phoff = u64::from_le_bytes(elf[0x20..0x28].try_into().expect("8 bytes")) as usize;
    let phentsize = u16_at(0x36);
    let phnum = u16_at(0x38);
    for i in 0..phnum {
        let at = phoff + i * phentsize;
        let Some(ph) = elf.get(at..at + 4) else {
            bail!("program header {i} is past the end of the file");
        };
        if u32::from_le_bytes(ph.try_into().expect("4 bytes")) == PT_INTERP {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse an ELF file that needs a dynamic loader.
pub fn check_static(elf: &[u8]) -> Result<()> {
    if needs_interpreter(elf)? {
        bail!(
            "it is dynamically linked, so it cannot be a guest's init; \
             use a static build (x86_64-unknown-linux-musl), as the releases are"
        );
    }
    Ok(())
}

/// Refuse anything but a static `arsonist-init` that speaks this arsonist's
/// boot protocol.
// [spec:ars:req:runtime.boot.static-init+1]
pub fn check_init(elf: &[u8]) -> Result<()> {
    check_static(elf)?;
    match boot_protocol_of(elf) {
        Some(version) if version == BOOT_PROTOCOL_VERSION => Ok(()),
        Some(version) => bail!(
            "it speaks boot protocol {version} and this arsonist {BOOT_PROTOCOL_VERSION}; \
             use the {INIT_NAME} built with this arsonist"
        ),
        None => bail!(
            "it names no boot protocol, so it is not an {INIT_NAME}; \
             an arsonist executable cannot be a guest's init"
        ),
    }
}

/// Where the guest init is: `configured` (`firecracker.init`) when set,
/// else [`INIT_NAME`] in the directory of the running executable.
// [spec:ars:req:runtime.boot.static-init+1]
pub fn init_path(configured: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = configured {
        return Ok(path.to_path_buf());
    }
    let exe = std::env::current_exe().context("finding the arsonist executable")?;
    Ok(exe.with_file_name(INIT_NAME))
}

/// Read the guest init from [`init_path`] and [`check_init`] it.
// [spec:ars:req:runtime.boot.static-init+1]
pub fn load_init(configured: Option<&Path>) -> Result<Vec<u8>> {
    let path = init_path(configured)?;
    let init = match fs::read(&path) {
        Ok(init) => init,
        Err(e) if e.kind() == ErrorKind::NotFound => bail!(
            "no guest init at {}: install the {INIT_NAME} released with this arsonist there, \
             or set [firecracker] init to its path",
            path.display()
        ),
        Err(e) => return Err(e).with_context(|| format!("reading guest init {}", path.display())),
    };
    check_init(&init).with_context(|| format!("guest init {}", path.display()))?;
    Ok(init)
}

/// [`check_init`] `init` and put it at `dest`, renaming it into place so
/// that a boot never reads half of it. False when `dest` already held it.
pub fn install_init(init: &[u8], dest: &Path) -> Result<bool> {
    check_init(init)?;
    if fs::read(dest).is_ok_and(|have| have == init) {
        return Ok(false);
    }
    let tmp = dest.with_file_name(format!(".{INIT_NAME}.new"));
    fs::write(&tmp, init).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    fs::rename(&tmp, dest).with_context(|| format!("installing {}", dest.display()))?;
    Ok(true)
}

/// The init at `path` as `arsonist status` reports it: the boot protocol
/// it speaks, or why the host would refuse to boot it.
pub fn describe_init(path: &Path) -> String {
    match fs::read(path) {
        Ok(init) => match check_init(&init) {
            Ok(()) => format!("{}, boot protocol {BOOT_PROTOCOL_VERSION}", path.display()),
            Err(e) => format!("{}, unusable: {e:#}", path.display()),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => format!("{}, missing", path.display()),
        Err(e) => format!("{}, unreadable: {e}", path.display()),
    }
}

/// A minimal 64-bit little-endian ELF executable with one program header of
/// `kind`, and when `boot_protocol` is set, a `PT_NOTE` naming it.
#[cfg(test)]
pub(crate) fn test_elf(kind: u32, boot_protocol: Option<u32>) -> Vec<u8> {
    let phnum: u16 = if boot_protocol.is_some() { 2 } else { 1 };
    let notes_at = 64 + 56 * u64::from(phnum);
    let mut elf = vec![0u8; notes_at as usize];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    elf[0x38..0x3a].copy_from_slice(&phnum.to_le_bytes());
    elf[64..68].copy_from_slice(&kind.to_le_bytes());
    if let Some(version) = boot_protocol {
        let note = 120;
        elf[note..note + 4].copy_from_slice(&4u32.to_le_bytes());
        elf[note + 8..note + 16].copy_from_slice(&notes_at.to_le_bytes());
        elf[note + 32..note + 40].copy_from_slice(&28u64.to_le_bytes());
        for word in [9, 4, arsonist_boot::NT_BOOT_PROTOCOL] {
            elf.extend_from_slice(&u32::to_le_bytes(word));
        }
        elf.extend_from_slice(b"arsonist\0\0\0\0");
        elf.extend_from_slice(&version.to_le_bytes());
    }
    elf
}

#[cfg(test)]
mod tests {
    use super::*;

    const PT_LOAD: u32 = 1;

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[cfg(target_os = "linux")]
    #[test]
    fn the_test_binary_itself_is_read() {
        let me = std::fs::read("/proc/self/exe").unwrap();
        let dynamic = needs_interpreter(&me).unwrap();
        assert_eq!(dynamic, cfg!(target_env = "gnu"));
        assert!(check_init(&me).is_err(), "arsonist is no guest init");
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn interpreter_headers_require_a_dynamic_loader() {
        let mut elf = test_elf(PT_LOAD, None);
        assert!(check_static(&elf).is_ok());
        elf[64..68].copy_from_slice(&PT_INTERP.to_le_bytes());
        assert!(needs_interpreter(&elf).unwrap());
        assert!(check_static(&elf).is_err());
        assert!(needs_interpreter(&elf[..66]).is_err());
        let dynamic = test_elf(PT_INTERP, Some(BOOT_PROTOCOL_VERSION));
        let err = check_init(&dynamic).unwrap_err().to_string();
        assert!(err.contains("dynamically linked"), "{err}");
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn non_elf_is_refused() {
        assert!(needs_interpreter(b"#!/bin/sh\n").is_err());
        assert!(check_init(b"#!/bin/sh\n").is_err());
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn inits_must_speak_this_boot_protocol() {
        assert!(check_init(&test_elf(PT_LOAD, Some(BOOT_PROTOCOL_VERSION))).is_ok());

        let older = test_elf(PT_LOAD, Some(BOOT_PROTOCOL_VERSION - 1));
        let err = check_init(&older).unwrap_err().to_string();
        let expected = format!(
            "boot protocol {} and this arsonist {BOOT_PROTOCOL_VERSION}",
            BOOT_PROTOCOL_VERSION - 1
        );
        assert!(err.contains(&expected), "{err}");

        let unmarked = test_elf(PT_LOAD, None);
        let err = check_init(&unmarked).unwrap_err().to_string();
        assert!(err.contains("names no boot protocol"), "{err}");
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn the_init_defaults_to_beside_arsonist() {
        let configured = Path::new("/opt/cicada/arsonist-init");
        assert_eq!(init_path(Some(configured)).unwrap(), configured);
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            init_path(None).unwrap(),
            exe.parent().unwrap().join(INIT_NAME)
        );
    }

    #[test]
    fn a_carried_init_is_one_the_host_boots() {
        if let Some(init) = BUILT_WITH_INIT {
            check_init(init).unwrap();
        }
    }

    #[test]
    fn installs_replace_only_a_different_init() {
        let dir = std::env::temp_dir().join(format!("arsonist-install-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join(INIT_NAME);
        assert_eq!(describe_init(&dest), format!("{}, missing", dest.display()));

        let unmarked = test_elf(PT_LOAD, None);
        assert!(install_init(&unmarked, &dest).is_err());
        assert!(!dest.exists());

        let init = test_elf(PT_LOAD, Some(BOOT_PROTOCOL_VERSION));
        assert!(install_init(&init, &dest).unwrap());
        assert!(!install_init(&init, &dest).unwrap());
        assert_eq!(fs::read(&dest).unwrap(), init);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            describe_init(&dest),
            format!("{}, boot protocol {BOOT_PROTOCOL_VERSION}", dest.display())
        );

        fs::write(&dest, test_elf(PT_LOAD, Some(BOOT_PROTOCOL_VERSION + 1))).unwrap();
        assert!(describe_init(&dest).contains(", unusable: it speaks boot protocol"));
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:runtime.boot.static-init+1/test]
    #[test]
    fn missing_and_mismatched_inits_are_named() {
        let dir = std::env::temp_dir().join(format!("arsonist-elf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join(INIT_NAME);
        let err = format!("{:#}", load_init(Some(&missing)).unwrap_err());
        assert!(
            err.contains("no guest init at") && err.contains("[firecracker] init"),
            "{err}"
        );

        std::fs::write(&missing, test_elf(PT_LOAD, Some(BOOT_PROTOCOL_VERSION + 1))).unwrap();
        let err = format!("{:#}", load_init(Some(&missing)).unwrap_err());
        assert!(
            err.starts_with(&format!("guest init {}: ", missing.display())),
            "{err}"
        );

        let good = test_elf(PT_LOAD, Some(BOOT_PROTOCOL_VERSION));
        std::fs::write(&missing, &good).unwrap();
        assert_eq!(load_init(Some(&missing)).unwrap(), good);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
