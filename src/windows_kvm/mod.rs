//! Linux KVM backend (`backend = "windows-kvm"`) for running Windows x86_64
//! VMs and Windows Server 2025 LTSC UVM-hosted OCI containers on `/dev/kvm`.

pub mod cache;
pub mod qmp;
pub mod runtime;
pub mod sandbox;
pub mod snapshot;
pub mod uvm;
pub mod vm;
#[cfg(all(test, target_os = "linux", feature = "windows-kvm-tests"))]
mod vm_tests;
pub mod vsock;
