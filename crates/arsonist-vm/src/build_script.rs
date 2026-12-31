use std::{env, fs, path::PathBuf};

/// Release builds name the static arsonist-init they ship in
/// `ARSONIST_INIT`, and `arsonist setup` installs this copy of it.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(arsonist_embedded_init)");
    println!("cargo:rerun-if-env-changed=ARSONIST_INIT");
    let Some(init) = env::var_os("ARSONIST_INIT") else {
        return;
    };
    let init = PathBuf::from(init);
    println!("cargo:rerun-if-changed={}", init.display());
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    fs::copy(&init, out_dir.join("arsonist-init"))
        .unwrap_or_else(|e| panic!("copying ARSONIST_INIT {}: {e}", init.display()));
    println!("cargo:rustc-cfg=arsonist_embedded_init");
}
