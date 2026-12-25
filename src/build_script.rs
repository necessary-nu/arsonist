use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rerun-if-changed=src/os_log.c");
    println!("cargo:rerun-if-changed=src/build/recipe.schema.styx");
    println!("cargo:rerun-if-changed=src/build/lock.schema.styx");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    embed_init(&out_dir);
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build_os_log(&out_dir);
    }
}

/// Release builds name the static arsonist-init they ship in
/// `ARSONIST_INIT`, and `arsonist setup` installs this copy of it.
fn embed_init(out_dir: &Path) {
    println!("cargo::rustc-check-cfg=cfg(arsonist_embedded_init)");
    println!("cargo:rerun-if-env-changed=ARSONIST_INIT");
    let Some(init) = env::var_os("ARSONIST_INIT") else {
        return;
    };
    let init = PathBuf::from(init);
    println!("cargo:rerun-if-changed={}", init.display());
    fs::copy(&init, out_dir.join("arsonist-init"))
        .unwrap_or_else(|e| panic!("copying ARSONIST_INIT {}: {e}", init.display()));
    println!("cargo:rustc-cfg=arsonist_embedded_init");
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
