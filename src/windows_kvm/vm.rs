//! Unprivileged QEMU/KVM + OVMF + `swtpm` launcher for `windows-kvm`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

/// Memory backing file settings for `MAP_PRIVATE` warm-snapshot sharing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryBacking {
    pub path: PathBuf,
    /// `true` while capturing a snapshot; `false` (`MAP_PRIVATE` CoW) on warm restore.
    pub share: bool,
}

/// Optional host TAP attachment for `egress` / `allowlist` (`None` for `--network none`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapAttach {
    pub ifname: String,
    pub mac: String,
    /// Pre-opened TAP fd passed across `exec` so unprivileged QEMU never needs `CAP_NET_ADMIN`.
    pub fd: Option<i32>,
}

/// Additional disk attached on the VM's `virtio-scsi-pci` bus at launch time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScsiDisk {
    pub node_name: String,
    pub dev_id: String,
    pub path: PathBuf,
    pub format: String,
    pub read_only: bool,
    pub lun: u32,
}

/// Complete launch specification for one `windows-kvm` QEMU process.
// [spec:ars:req:windows-kvm.executor.qmp]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuConfig {
    pub qemu_bin: PathBuf,
    pub swtpm_bin: PathBuf,
    pub boot_dir: PathBuf,
    pub qmp_socket: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub uid: u32,
    pub gid: u32,
    pub boot_disk: PathBuf,
    pub ovmf_code: PathBuf,
    pub ovmf_vars: PathBuf,
    pub secure_boot: bool,
    pub enable_vtpm: bool,
    pub swtpm_state_dir: Option<PathBuf>,
    pub enable_ui: bool,
    pub vsock_cid: u32,
    pub tap: Option<TapAttach>,
    pub extra_disks: Vec<ScsiDisk>,
    pub memory_backing: Option<MemoryBacking>,
    pub incoming_defer: bool,
    pub serial_log: Option<PathBuf>,
}

impl QemuConfig {
    pub fn swtpm_socket(&self) -> PathBuf {
        self.boot_dir.join("swtpm.sock")
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=64).contains(&self.vcpus),
            "vcpus must be in 1..=64, got {}",
            self.vcpus
        );
        ensure!(
            self.memory_mib >= 128,
            "memory_mib must be at least 128, got {}",
            self.memory_mib
        );
        ensure!(
            self.vsock_cid >= 3,
            "vsock_cid must be >= 3 (0..=2 are reserved), got {}",
            self.vsock_cid
        );
        Ok(())
    }
}

/// Build the complete `qemu-system-x86_64` CLI arguments for one Windows KVM boot.
// [spec:ars:req:windows-kvm.executor.qmp]
pub fn build_qemu_args(cfg: &QemuConfig) -> Result<Vec<String>> {
    cfg.validate()?;
    let mut args: Vec<String> = vec![
        "-nodefaults".into(),
        "-no-user-config".into(),
        "-display".into(),
        "none".into(),
        "-enable-kvm".into(),
    ];

    let mut machine = String::from("q35,accel=kvm,sata=off,smbus=off,hpet=off,vmport=off,usb=off");
    if !cfg.enable_ui {
        machine.push_str(",i8042=off,graphics=off");
    }
    if cfg.secure_boot {
        machine.push_str(",smm=on");
    }
    if cfg.memory_backing.is_some() {
        machine.push_str(",memory-backend=ram0");
    }
    args.extend(["-machine".into(), machine]);

    // Hyper-V enlightenments keep Windows NT scheduling, timers, and TLB flushes fast under KVM.
    args.extend([
        "-cpu".into(),
        "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_time".into(),
        "-smp".into(),
        cfg.vcpus.to_string(),
        "-m".into(),
        format!("{}M", cfg.memory_mib),
    ]);

    if let Some(mem) = &cfg.memory_backing {
        let size_bytes = cfg
            .memory_mib
            .checked_mul(1024 * 1024)
            .context("RAM size overflow")?;
        let share_opts = if mem.share {
            "share=on"
        } else {
            "share=off,readonly=on,rom=off"
        };
        args.extend([
            "-object".into(),
            format!(
                "memory-backend-file,id=ram0,mem-path={},size={size_bytes},{share_opts}",
                mem.path.display()
            ),
        ]);
    }

    if cfg.secure_boot {
        args.extend([
            "-global".into(),
            "driver=cfi.pflash01,property=secure,value=on".into(),
        ]);
    }
    args.extend([
        "-drive".into(),
        format!(
            "if=pflash,format=raw,readonly=on,file={}",
            cfg.ovmf_code.display()
        ),
        "-drive".into(),
        format!("if=pflash,format=raw,file={}", cfg.ovmf_vars.display()),
    ]);

    args.extend([
        "-vga".into(),
        if cfg.enable_ui { "virtio" } else { "none" }.into(),
    ]);

    args.extend([
        "-object".into(),
        "rng-random,id=rng0,filename=/dev/urandom".into(),
        "-device".into(),
        "virtio-rng-pci,rng=rng0".into(),
        "-device".into(),
        "virtio-scsi-pci,id=scsi0".into(),
        "-blockdev".into(),
        format!(
            "driver=qcow2,node-name=osdisk,discard=unmap,detect-zeroes=unmap,file.driver=file,file.filename={}",
            cfg.boot_disk.display()
        ),
        "-device".into(),
        "scsi-hd,id=os0,bus=scsi0.0,lun=0,drive=osdisk,bootindex=1,rotation_rate=1".into(),
        "-device".into(),
        format!("vhost-vsock-pci,id=vsock0,guest-cid={}", cfg.vsock_cid),
    ]);

    for disk in &cfg.extra_disks {
        let ro = if disk.read_only { "on" } else { "off" };
        let locking = if disk.read_only { "off" } else { "auto" };
        args.extend([
            "-blockdev".into(),
            format!(
                "driver={},node-name={},read-only={ro},file.driver=file,file.filename={},file.locking={locking}",
                disk.format,
                disk.node_name,
                disk.path.display()
            ),
            "-device".into(),
            format!(
                "scsi-hd,id={},bus=scsi0.0,lun={},drive={}",
                disk.dev_id, disk.lun, disk.node_name
            ),
        ]);
    }

    if cfg.enable_vtpm {
        let sock = cfg.swtpm_socket();
        args.extend([
            "-chardev".into(),
            format!("socket,id=chrtpm,path={}", sock.display()),
            "-tpmdev".into(),
            "emulator,id=tpm0,chardev=chrtpm".into(),
            "-device".into(),
            "tpm-tis,tpmdev=tpm0".into(),
        ]);
    }

    if let Some(tap) = &cfg.tap {
        let netdev = match tap.fd {
            Some(fd) => format!("tap,id=net0,fd={fd}"),
            None => format!("tap,id=net0,ifname={},script=no,downscript=no", tap.ifname),
        };
        args.extend([
            "-netdev".into(),
            netdev,
            "-device".into(),
            format!("virtio-net-pci,netdev=net0,mac={}", tap.mac),
        ]);
    }

    if let Some(serial) = &cfg.serial_log {
        args.extend([
            "-chardev".into(),
            format!("file,id=ser0,path={}", serial.display()),
            "-serial".into(),
            "chardev:ser0".into(),
        ]);
    }

    args.extend([
        "-qmp".into(),
        format!("unix:{},server=on,wait=off", cfg.qmp_socket.display()),
        "-sandbox".into(),
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny".into(),
    ]);

    if cfg.incoming_defer {
        args.extend(["-incoming".into(), "defer".into()]);
    }

    Ok(args)
}

/// Build the `swtpm socket` argument vector for one per-boot vTPM 2.0 emulator.
pub fn build_swtpm_args(state_dir: &Path, socket_path: &Path) -> Vec<String> {
    vec![
        "socket".into(),
        "--tpmstate".into(),
        format!("dir={}", state_dir.display()),
        "--ctrl".into(),
        format!("type=unixio,path={}", socket_path.display()),
        "--tpm2".into(),
    ]
}

/// Read the first line of `qemu-system-x86_64 --version` for snapshot keying.
pub fn qemu_version(qemu_bin: &Path) -> Result<String> {
    let out = Command::new(qemu_bin)
        .arg("--version")
        .output()
        .with_context(|| format!("running {} --version", qemu_bin.display()))?;
    ensure!(
        out.status.success(),
        "{} --version failed ({})",
        qemu_bin.display(),
        out.status
    );
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("unknown")
        .trim()
        .to_string();
    Ok(first)
}

/// Running QEMU/KVM process (and optional sibling `swtpm` emulator).
pub struct QemuInstance {
    qemu: Child,
    swtpm: Option<Child>,
    qmp_socket: PathBuf,
}

impl QemuInstance {
    /// Launch `swtpm` (if `enable_vtpm`) and `qemu-system-x86_64`, dropping to
    /// `cfg.uid`/`cfg.gid` when running as root.
    // [spec:ars:req:windows-kvm.executor.qmp]
    pub fn spawn(cfg: &QemuConfig) -> Result<Self> {
        let args = build_qemu_args(cfg)?;
        fs::create_dir_all(&cfg.boot_dir)?;
        let _ = fs::remove_file(&cfg.qmp_socket);

        #[cfg(unix)]
        let drop_privs = unsafe { libc::geteuid() == 0 };
        #[cfg(not(unix))]
        let drop_privs = false;

        #[cfg(unix)]
        if drop_privs {
            chown_tree(&cfg.boot_dir, cfg.uid, cfg.gid)?;
        }

        let swtpm = if cfg.enable_vtpm {
            let state_dir = cfg
                .swtpm_state_dir
                .clone()
                .unwrap_or_else(|| cfg.boot_dir.join("swtpm"));
            fs::create_dir_all(&state_dir)?;
            let sock = cfg.swtpm_socket();
            let _ = fs::remove_file(&sock);

            #[cfg(unix)]
            if drop_privs {
                chown_tree(&state_dir, cfg.uid, cfg.gid)?;
            }

            let mut cmd = Command::new(&cfg.swtpm_bin);
            cmd.args(build_swtpm_args(&state_dir, &sock))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            #[cfg(unix)]
            if drop_privs {
                use std::os::unix::process::CommandExt;
                cmd.uid(cfg.uid).gid(cfg.gid);
            }
            let mut child = cmd
                .spawn()
                .with_context(|| format!("spawning {}", cfg.swtpm_bin.display()))?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !sock.exists() {
                if let Some(status) = child.try_wait()? {
                    let mut err = String::new();
                    if let Some(mut s) = child.stderr.take() {
                        use std::io::Read;
                        let _ = s.read_to_string(&mut err);
                    }
                    bail!("swtpm exited early ({status}): {}", err.trim());
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("timed out waiting for swtpm socket {}", sock.display());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Some(child)
        } else {
            None
        };

        let mut cmd = Command::new(&cfg.qemu_bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        if drop_privs {
            use std::os::unix::process::CommandExt;
            let uid = cfg.uid;
            let gid = cfg.gid;
            let kvm_gid = kvm_group_gid();
            // SAFETY: only async-signal-safe libc syscalls (`setgroups`, `setgid`, `setuid`).
            unsafe {
                cmd.pre_exec(move || {
                    if let Some(kg) = kvm_gid {
                        let gids: [libc::gid_t; 1] = [kg];
                        if libc::setgroups(1, gids.as_ptr()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if libc::setgid(gid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let qemu = cmd
            .spawn()
            .with_context(|| format!("spawning {}", cfg.qemu_bin.display()))?;

        Ok(Self {
            qemu,
            swtpm,
            qmp_socket: cfg.qmp_socket.clone(),
        })
    }

    pub fn pid(&self) -> u32 {
        self.qemu.id()
    }

    pub fn qmp_socket(&self) -> &Path {
        &self.qmp_socket
    }

    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>> {
        Ok(self.qemu.try_wait()?)
    }

    pub fn wait(&mut self) -> Result<std::process::ExitStatus> {
        Ok(self.qemu.wait()?)
    }

    pub fn kill(&mut self) {
        let _ = self.qemu.kill();
        let _ = self.qemu.wait();
        if let Some(mut swtpm) = self.swtpm.take() {
            let _ = swtpm.kill();
            let _ = swtpm.wait();
        }
    }

    pub fn take_stderr(&mut self) -> String {
        let mut out = String::new();
        if let Some(mut s) = self.qemu.stderr.take() {
            use std::io::Read;
            let _ = s.read_to_string(&mut out);
        }
        out
    }
}

impl Drop for QemuInstance {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(target_os = "linux")]
fn kvm_group_gid() -> Option<u32> {
    nix::unistd::Group::from_name("kvm")
        .ok()
        .flatten()
        .map(|g| g.gid.as_raw())
}

#[cfg(unix)]
fn chown_tree(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use nix::unistd::{Gid, Uid, chown};
    let u = Some(Uid::from_raw(uid));
    let g = Some(Gid::from_raw(gid));
    chown(path, u, g).with_context(|| format!("chown {}", path.display()))?;
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            chown_tree(&entry.path(), uid, gid)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> QemuConfig {
        QemuConfig {
            qemu_bin: PathBuf::from("/usr/bin/qemu-system-x86_64"),
            swtpm_bin: PathBuf::from("/usr/bin/swtpm"),
            boot_dir: PathBuf::from("/tmp/boot"),
            qmp_socket: PathBuf::from("/tmp/boot/qmp.sock"),
            vcpus: 4,
            memory_mib: 4096,
            uid: 900_000,
            gid: 900_000,
            boot_disk: PathBuf::from("/tmp/boot/boot.qcow2"),
            ovmf_code: PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"),
            ovmf_vars: PathBuf::from("/tmp/boot/ovmf_vars.fd"),
            secure_boot: true,
            enable_vtpm: true,
            swtpm_state_dir: None,
            enable_ui: false,
            vsock_cid: 10,
            tap: Some(TapAttach {
                ifname: "arsonist-win-1".into(),
                mac: "02:61:72:00:00:01".into(),
                fd: Some(7),
            }),
            extra_disks: vec![],
            memory_backing: Some(MemoryBacking {
                path: PathBuf::from("/tmp/snap/snapshot.mem"),
                share: false,
            }),
            incoming_defer: true,
            serial_log: None,
        }
    }

    // [spec:ars:req:windows-kvm.executor.qmp/test]
    #[test]
    fn qemu_args_configure_kvm_devices_and_sandbox() {
        let cfg = sample_cfg();
        let args = build_qemu_args(&cfg).unwrap();
        let joined = args.join(" ");

        assert!(joined.contains("-enable-kvm"));
        assert!(joined.contains(
            "q35,accel=kvm,sata=off,smbus=off,hpet=off,vmport=off,usb=off,i8042=off,graphics=off,smm=on,memory-backend=ram0"
        ));
        assert!(joined.contains("hv_relaxed,hv_vapic"));
        assert!(joined.contains(
            "memory-backend-file,id=ram0,mem-path=/tmp/snap/snapshot.mem,size=4294967296,share=off,readonly=on,rom=off"
        ));
        assert!(joined.contains("discard=unmap,detect-zeroes=unmap"));
        assert!(
            joined.contains(
                "scsi-hd,id=os0,bus=scsi0.0,lun=0,drive=osdisk,bootindex=1,rotation_rate=1"
            )
        );
        assert!(joined.contains("vhost-vsock-pci,id=vsock0,guest-cid=10"));
        assert!(joined.contains("tpm-tis,tpmdev=tpm0"));
        assert!(joined.contains("tap,id=net0,fd=7"));
        assert!(joined.contains(
            "-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
        ));
        assert!(joined.contains("-incoming defer"));

        let mut no_net = cfg.clone();
        no_net.tap = None;
        no_net.enable_vtpm = false;
        no_net.incoming_defer = false;
        no_net.enable_ui = true;
        let no_net_joined = build_qemu_args(&no_net).unwrap().join(" ");
        assert!(!no_net_joined.contains("virtio-net-pci"));
        assert!(!no_net_joined.contains("tpm-tis"));
        assert!(!no_net_joined.contains("-incoming"));
        assert!(!no_net_joined.contains("i8042=off"));
        assert!(!no_net_joined.contains("graphics=off"));

        // Reserved CIDs (0, 1, 2) are rejected.
        let mut bad_cid = cfg;
        bad_cid.vsock_cid = 2;
        assert!(build_qemu_args(&bad_cid).is_err());
    }
}
