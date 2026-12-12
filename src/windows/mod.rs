//! Windows platform adapters for Arsonist's Arrowslit backends
//! (`windows-container` and `windows-hyperv`).

pub mod cache;
pub mod dispatcher;
pub mod guest;
pub mod hv_socket;
pub mod network;
pub mod protocol;
pub mod runtime;
pub mod sandbox;
pub mod service;
pub mod snapshot;
#[cfg(all(test, windows, feature = "windows-vm-tests"))]
mod vm_tests;
