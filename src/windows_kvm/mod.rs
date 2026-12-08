//! Linux KVM backend (`backend = "windows-kvm"`) for running Windows x86_64
//! VMs and Windows Server 2025 LTSC UVM-hosted OCI containers on `/dev/kvm`.

pub mod qmp;
pub mod vm;
