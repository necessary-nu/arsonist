//! Minimal PAX/USTAR tar writer for streaming a build step's `/out` or
//! overlayfs upper directory back to the host over vsock without adding any
//! host-only crates to `arsonist-init` ([spec:ars:req:build.step.isolation]).

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use anyhow::{Context, Result};

/// Write a directory tree rooted at `root` as a deterministic POSIX PAX/USTAR
/// tar stream, preserving regular files, directories, symlinks, character/block
/// devices (including overlayfs 0/0 whiteouts), FIFOs, numeric uid/gid, modes,
/// and extended attributes (`SCHILY.xattr.*`, including `trusted.overlay.opaque`).
// [spec:ars:req:build.step.isolation]
pub(super) fn write_dir_tar(root: &Path, out: &mut impl Write) -> Result<()> {
    let mut entries = Vec::new();
    collect_paths(root, Path::new(""), &mut entries)?;
    entries.sort();

    for rel in entries {
        let full = root.join(&rel);
        let rel_bytes = rel.as_os_str().as_bytes();
        write_entry(&full, rel_bytes, out)
            .with_context(|| format!("archiving {}", full.display()))?;
    }
    // Two 512-byte zero blocks terminate a tar archive.
    out.write_all(&[0u8; 1024])?;
    out.flush()?;
    Ok(())
}

fn collect_paths(root: &Path, rel: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<()> {
    let dir = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let mut children: Vec<std::path::PathBuf> = fs::read_dir(&dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .map(|name| rel.join(name))
        .collect();
    children.sort();
    for child in children {
        let full = root.join(&child);
        let meta =
            fs::symlink_metadata(&full).with_context(|| format!("stat {}", full.display()))?;
        out.push(child.clone());
        if meta.file_type().is_dir() {
            collect_paths(root, &child, out)?;
        }
    }
    Ok(())
}

fn write_entry(full: &Path, rel_bytes: &[u8], out: &mut impl Write) -> Result<()> {
    let meta = fs::symlink_metadata(full)?;
    let ft = meta.file_type();
    let mode = meta.mode() & 0o7777;
    let uid = u64::from(meta.uid());
    let gid = u64::from(meta.gid());
    let mtime = meta.mtime().max(0) as u64;

    let mut pax_records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (k, v) in read_xattrs(full) {
        pax_records.push((format!("SCHILY.xattr.{k}").into_bytes(), v));
    }

    let (typeflag, size, link_bytes, dev_major, dev_minor) = if ft.is_file() {
        (b'0', meta.len(), Vec::new(), 0u32, 0u32)
    } else if ft.is_dir() {
        (b'5', 0, Vec::new(), 0, 0)
    } else if ft.is_symlink() {
        let target = fs::read_link(full)?;
        (b'2', 0, target.as_os_str().as_bytes().to_vec(), 0, 0)
    } else if ft.is_char_device() {
        let rdev = meta.rdev();
        (b'3', 0, Vec::new(), major(rdev), minor(rdev))
    } else if ft.is_block_device() {
        let rdev = meta.rdev();
        (b'4', 0, Vec::new(), major(rdev), minor(rdev))
    } else if ft.is_fifo() {
        (b'6', 0, Vec::new(), 0, 0)
    } else {
        return Ok(());
    };

    if rel_bytes.len() > 100 {
        pax_records.push((b"path".to_vec(), rel_bytes.to_vec()));
    }
    if link_bytes.len() > 100 {
        pax_records.push((b"linkpath".to_vec(), link_bytes.clone()));
    }

    if !pax_records.is_empty() {
        let pax_data = encode_pax(&pax_records);
        let pax_name = b"PaxHeaders/entry";
        let hdr = build_header(
            pax_name,
            b'x',
            0o644,
            0,
            0,
            pax_data.len() as u64,
            0,
            b"",
            0,
            0,
        );
        out.write_all(&hdr)?;
        out.write_all(&pax_data)?;
        pad_to_512(pax_data.len() as u64, out)?;
    }

    let name_field = if rel_bytes.len() <= 100 {
        rel_bytes
    } else {
        &rel_bytes[..100]
    };
    let link_field = if link_bytes.len() <= 100 {
        link_bytes.as_slice()
    } else {
        &link_bytes[..100]
    };

    let hdr = build_header(
        name_field, typeflag, mode, uid, gid, size, mtime, link_field, dev_major, dev_minor,
    );
    out.write_all(&hdr)?;

    if typeflag == b'0' && size > 0 {
        let mut f = File::open(full)?;
        let copied = io::copy(&mut f, out)?;
        pad_to_512(copied, out)?;
    }
    Ok(())
}

fn pad_to_512(written: u64, out: &mut impl Write) -> io::Result<()> {
    let rem = (written % 512) as usize;
    if rem != 0 {
        let zeros = [0u8; 512];
        out.write_all(&zeros[..512 - rem])?;
    }
    Ok(())
}

fn encode_pax(records: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in records {
        let body_len = 1 + k.len() + 1 + v.len() + 1;
        let mut digits = 1usize;
        loop {
            let total = digits + body_len;
            let actual_digits = total.to_string().len();
            if actual_digits == digits {
                out.extend_from_slice(total.to_string().as_bytes());
                out.push(b' ');
                out.extend_from_slice(k);
                out.push(b'=');
                out.extend_from_slice(v);
                out.push(b'\n');
                break;
            }
            digits = actual_digits;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_header(
    name: &[u8],
    typeflag: u8,
    mode: u32,
    uid: u64,
    gid: u64,
    size: u64,
    mtime: u64,
    linkname: &[u8],
    dev_major: u32,
    dev_minor: u32,
) -> [u8; 512] {
    let mut h = [0u8; 512];
    let nlen = name.len().min(100);
    h[..nlen].copy_from_slice(&name[..nlen]);
    write_octal(&mut h[100..108], u64::from(mode));
    write_octal(&mut h[108..116], uid);
    write_octal(&mut h[116..124], gid);
    write_octal(&mut h[124..136], size);
    write_octal(&mut h[136..148], mtime);
    h[148..156].fill(b' ');
    h[156] = typeflag;
    let llen = linkname.len().min(100);
    h[157..157 + llen].copy_from_slice(&linkname[..llen]);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    if typeflag == b'3' || typeflag == b'4' {
        write_octal(&mut h[329..337], u64::from(dev_major));
        write_octal(&mut h[337..345], u64::from(dev_minor));
    }
    let cksum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{cksum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

fn write_octal(slot: &mut [u8], val: u64) {
    let width = slot.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(width);
    slot[..width].copy_from_slice(&bytes[start..]);
    slot[width] = 0;
}

fn major(dev: u64) -> u32 {
    (((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0000_0fff)) as u32
}

fn minor(dev: u64) -> u32 {
    (((dev >> 12) & 0xffff_ff00) | (dev & 0x0000_00ff)) as u32
}

fn read_xattrs(path: &Path) -> Vec<(String, Vec<u8>)> {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return Vec::new();
    };
    let len = unsafe { libc::llistxattr(cpath.as_ptr(), std::ptr::null_mut(), 0) };
    if len <= 0 {
        return Vec::new();
    }
    let mut names = vec![0u8; len as usize];
    let got = unsafe { libc::llistxattr(cpath.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    if got <= 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_name in names[..got as usize].split(|&b| b == 0) {
        if raw_name.is_empty() {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            continue;
        };
        let Ok(cname) = CString::new(raw_name) else {
            continue;
        };
        let vlen =
            unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
        if vlen < 0 {
            continue;
        }
        let mut val = vec![0u8; vlen as usize];
        if vlen > 0 {
            let vgot = unsafe {
                libc::lgetxattr(
                    cpath.as_ptr(),
                    cname.as_ptr(),
                    val.as_mut_ptr().cast(),
                    val.len(),
                )
            };
            if vgot < 0 {
                continue;
            }
            val.truncate(vgot as usize);
        }
        out.push((name_str.to_owned(), val));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}
