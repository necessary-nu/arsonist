//! Write a guest's initramfs the way a slot does, for booting a guest
//! outside Firecracker, as scripts/qemu-boot.sh does.
//!
//! cargo run --example initramfs -- <static arsonist-init> <guest-config.json> <out.cpio> [host files...]

#[cfg(unix)]
fn main() -> anyhow::Result<()> {
    use std::fs::{self, File};
    use std::io::BufWriter;
    use std::path::Path;

    use anyhow::bail;
    use arsonist::protocol::GuestConfig;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [init, config, out, files @ ..] = args.as_slice() else {
        bail!(
            "usage: initramfs <static arsonist-init> <guest-config.json> <out.cpio> [host files...]"
        );
    };
    let init = fs::read(init)?;
    arsonist::elf::check_init(&init, arsonist::elf::default_linux_platform())?;
    let config: GuestConfig = serde_json::from_slice(&fs::read(config)?)?;
    let files: Vec<arsonist::initramfs::FileSource<'_>> = files
        .iter()
        .map(|p| arsonist::initramfs::FileSource::Host(Path::new(p)))
        .collect();
    arsonist::initramfs::write(BufWriter::new(File::create(out)?), &init, &config, &files)
}

#[cfg(not(unix))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("the initramfs example builds Linux initramfs images and requires Unix")
}
