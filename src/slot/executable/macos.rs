use anyhow::{Result, ensure};

const PROC_PIDREGIONPATHINFO: i32 = 8;

unsafe extern "C" {
    fn _dyld_get_image_header(image_index: u32) -> *const std::ffi::c_void;
}

// sys/proc_info.h: proc_regioninfo and proc_regionwithpathinfo are not exposed by libc.
#[repr(C)]
struct Region {
    protection: u32,
    max_protection: u32,
    inheritance: u32,
    flags: u32,
    offset: u64,
    behavior: u32,
    user_wired_count: u32,
    user_tag: u32,
    pages_resident: u32,
    pages_shared_now_private: u32,
    pages_swapped_out: u32,
    pages_dirtied: u32,
    ref_count: u32,
    shadow_depth: u32,
    share_mode: u32,
    private_pages_resident: u32,
    shared_pages_resident: u32,
    obj_id: u32,
    depth: u32,
    address: u64,
    size: u64,
}

#[repr(C)]
struct RegionPath {
    region: Region,
    vnode: libc::vnode_info_path,
}

pub(super) fn loaded_identity() -> Result<(u64, u64)> {
    // Reading the pathname's metadata can select a replacement installed since this process started.
    // The main image's mapped vnode identifies the executable that is actually running.
    // SAFETY: dyld owns the main image header for this process's lifetime; it is not dereferenced here.
    let address = unsafe { _dyld_get_image_header(0) } as u64;
    ensure!(address != 0, "main executable has no mapped Mach-O header");
    let mut information = std::mem::MaybeUninit::<RegionPath>::zeroed();
    let size = std::mem::size_of::<RegionPath>();
    // SAFETY: The SDK-compatible output buffer holds size bytes and remains writable through the call.
    let read = unsafe {
        libc::proc_pidinfo(
            std::process::id() as i32,
            PROC_PIDREGIONPATHINFO,
            address,
            information.as_mut_ptr().cast(),
            size.try_into()?,
        )
    };
    ensure!(
        read == size as i32,
        "reading the loaded executable vnode: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: proc_pidinfo returned the full initialized structure.
    let information = unsafe { information.assume_init() };
    ensure!(
        information.region.address <= address
            && address - information.region.address < information.region.size,
        "kernel returned a different executable mapping"
    );
    let stat = information.vnode.vip_vi.vi_stat;
    ensure!(stat.vst_ino != 0, "loaded executable has no file identity");
    Ok((stat.vst_dev.into(), stat.vst_ino))
}
