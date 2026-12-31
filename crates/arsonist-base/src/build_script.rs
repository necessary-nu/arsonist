use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rerun-if-changed=src/os_log.c");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
        build_os_log(&out_dir);
    }
}

fn build_os_log(out_dir: &Path) {
    let obj = out_dir.join("os_log.o");
    let lib = out_dir.join("libarsonist_oslog.a");

    let status = Command::new("/usr/bin/cc")
        .args(["-c", "-O2", "-Wall", "-Wextra", "src/os_log.c", "-o"])
        .arg(&obj)
        .status()
        .expect("invoking /usr/bin/cc for src/os_log.c");
    assert!(status.success(), "compiling src/os_log.c failed");

    let status = Command::new("/usr/bin/ar")
        .args(["rcs"])
        .arg(&lib)
        .arg(&obj)
        .status()
        .expect("invoking /usr/bin/ar for libarsonist_oslog.a");
    assert!(status.success(), "archiving libarsonist_oslog.a failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=arsonist_oslog");
}
