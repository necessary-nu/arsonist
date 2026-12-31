fn main() {
    println!("cargo:rerun-if-changed=crates/arsonist-build/src/recipe.schema.styx");
    println!("cargo:rerun-if-changed=crates/arsonist-build/src/lock.schema.styx");
}
