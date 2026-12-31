use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    println!("cargo:rerun-if-changed=crates/arsonist-build/src/recipe.schema.styx");
    println!("cargo:rerun-if-changed=crates/arsonist-build/src/lock.schema.styx");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    embed_init(&out_dir);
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
