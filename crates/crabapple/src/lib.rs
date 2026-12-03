pub mod protocol;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod channel;

#[cfg(all(target_os = "macos", target_arch = "aarch64", feature = "vm-tests"))]
mod confinement_test;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod executor;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod machine;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod network_admission;
