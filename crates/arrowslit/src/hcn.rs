//! Dynamic `computenetwork.dll` (HCN / HNS) bindings for NAT networks and
//! per-boot VFP endpoints.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{HMODULE, LocalFree};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::parse_guid_bytes;

type HcnNetwork = *mut c_void;
type HcnEndpoint = *mut c_void;
type Hresult = i32;

type FnCreateNetwork = unsafe extern "system" fn(
    *const [u8; 16],
    *const u16,
    *mut HcnNetwork,
    *mut *mut u16,
) -> Hresult;
type FnOpenNetwork =
    unsafe extern "system" fn(*const [u8; 16], *mut HcnNetwork, *mut *mut u16) -> Hresult;
type FnCloseNetwork = unsafe extern "system" fn(HcnNetwork) -> Hresult;
type FnDeleteNetwork = unsafe extern "system" fn(*const [u8; 16], *mut *mut u16) -> Hresult;
type FnCreateEndpoint = unsafe extern "system" fn(
    HcnNetwork,
    *const [u8; 16],
    *const u16,
    *mut HcnEndpoint,
    *mut *mut u16,
) -> Hresult;
type FnDeleteEndpoint = unsafe extern "system" fn(*const [u8; 16], *mut *mut u16) -> Hresult;
type FnCloseEndpoint = unsafe extern "system" fn(HcnEndpoint) -> Hresult;
type FnEnumerateEndpoints =
    unsafe extern "system" fn(*const u16, *mut *mut u16, *mut *mut u16) -> Hresult;

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

unsafe fn take_hcn_string(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        LocalFree(ptr as *mut c_void);
        text
    }
}

pub struct HcnApi {
    _module: HMODULE,
    create_network: FnCreateNetwork,
    open_network: FnOpenNetwork,
    close_network: FnCloseNetwork,
    delete_network: FnDeleteNetwork,
    create_endpoint: FnCreateEndpoint,
    delete_endpoint: FnDeleteEndpoint,
    close_endpoint: FnCloseEndpoint,
    enumerate_endpoints: FnEnumerateEndpoints,
}

impl HcnApi {
    pub fn load() -> Result<Self> {
        let dll = wide("computenetwork.dll");
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            bail!(
                "computenetwork.dll is unavailable: {}",
                std::io::Error::last_os_error()
            );
        }
        unsafe fn sym<T>(module: HMODULE, name: &[u8]) -> Result<T> {
            let p = unsafe { GetProcAddress(module, name.as_ptr()) };
            if p.is_none() {
                bail!(
                    "computenetwork.dll missing export {}",
                    String::from_utf8_lossy(name)
                );
            }
            Ok(unsafe { std::mem::transmute_copy(&p) })
        }
        unsafe {
            Ok(Self {
                _module: module,
                create_network: sym(module, b"HcnCreateNetwork\0")?,
                open_network: sym(module, b"HcnOpenNetwork\0")?,
                close_network: sym(module, b"HcnCloseNetwork\0")?,
                delete_network: sym(module, b"HcnDeleteNetwork\0")?,
                create_endpoint: sym(module, b"HcnCreateEndpoint\0")?,
                delete_endpoint: sym(module, b"HcnDeleteEndpoint\0")?,
                close_endpoint: sym(module, b"HcnCloseEndpoint\0")?,
                enumerate_endpoints: sym(module, b"HcnEnumerateEndpoints\0")?,
            })
        }
    }

    /// Ensure the NAT network exists (opening an existing one if already
    /// registered) and attach one VFP-filtered endpoint; dropping the lease
    /// deletes the endpoint.
    pub fn create_endpoint(
        &self,
        network_id: &str,
        network_doc_json: &str,
        endpoint_id: &str,
        endpoint_doc_json: &str,
    ) -> Result<HnsEndpointLease> {
        let net_guid = parse_guid_bytes(network_id)?;
        let ep_guid = parse_guid_bytes(endpoint_id)?;

        let mut net_handle: HcnNetwork = ptr::null_mut();
        let mut err_doc: *mut u16 = ptr::null_mut();
        let open_hr = unsafe { (self.open_network)(&net_guid, &mut net_handle, &mut err_doc) };
        let _ = unsafe { take_hcn_string(err_doc) };

        if open_hr < 0 || net_handle.is_null() {
            let net_doc_w = wide(network_doc_json);
            let mut create_err: *mut u16 = ptr::null_mut();
            let hr = unsafe {
                (self.create_network)(
                    &net_guid,
                    net_doc_w.as_ptr(),
                    &mut net_handle,
                    &mut create_err,
                )
            };
            let detail = unsafe { take_hcn_string(create_err) };
            if hr < 0 {
                bail!("HcnCreateNetwork failed (0x{:08x}): {detail}", hr as u32);
            }
        }

        let ep_doc_w = wide(endpoint_doc_json);
        let mut ep_handle: HcnEndpoint = ptr::null_mut();
        let mut ep_err: *mut u16 = ptr::null_mut();
        let hr = unsafe {
            (self.create_endpoint)(
                net_handle,
                &ep_guid,
                ep_doc_w.as_ptr(),
                &mut ep_handle,
                &mut ep_err,
            )
        };
        let ep_detail = unsafe { take_hcn_string(ep_err) };
        unsafe { (self.close_network)(net_handle) };
        if hr < 0 {
            bail!(
                "HcnCreateEndpoint failed (0x{:08x}): {ep_detail}",
                hr as u32
            );
        }
        unsafe { (self.close_endpoint)(ep_handle) };
        Ok(HnsEndpointLease {
            delete_endpoint: self.delete_endpoint,
            endpoint_id: endpoint_id.to_owned(),
            network_id: network_id.to_owned(),
            endpoint_guid: ep_guid,
        })
    }

    /// Delete every endpoint named `name`, returning how many there were.
    /// HNS keeps an endpoint until it is deleted, so one whose boot's
    /// process died holds its address until then.
    // [spec:ars:req:arrowslit.lifecycle.recovery]
    pub fn delete_endpoints_named(&self, name: &str) -> Result<usize> {
        let filter = serde_json::json!({ "Name": name }).to_string();
        let query = serde_json::json!({
            "SchemaVersion": { "Major": 2, "Minor": 0 },
            "Flags": 0,
            "Filter": filter,
        })
        .to_string();
        let query_w = wide(&query);
        let (mut found, mut err_doc): (*mut u16, *mut u16) = (ptr::null_mut(), ptr::null_mut());
        let hr = unsafe { (self.enumerate_endpoints)(query_w.as_ptr(), &mut found, &mut err_doc) };
        let detail = unsafe { take_hcn_string(err_doc) };
        let found = unsafe { take_hcn_string(found) };
        if hr < 0 {
            bail!(
                "HcnEnumerateEndpoints failed (0x{:08x}): {detail}",
                hr as u32
            );
        }
        let ids: Vec<String> = if found.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&found)?
        };
        for id in &ids {
            let guid = parse_guid_bytes(&id.trim_matches(['{', '}']).to_ascii_lowercase())?;
            let mut err_doc: *mut u16 = ptr::null_mut();
            let hr = unsafe { (self.delete_endpoint)(&guid, &mut err_doc) };
            let detail = unsafe { take_hcn_string(err_doc) };
            if hr < 0 {
                bail!(
                    "HcnDeleteEndpoint {id} failed (0x{:08x}): {detail}",
                    hr as u32
                );
            }
        }
        Ok(ids.len())
    }

    pub fn delete_network(&self, network_id: &str) -> Result<()> {
        let net_guid = parse_guid_bytes(network_id)?;
        let mut err_doc: *mut u16 = ptr::null_mut();
        let hr = unsafe { (self.delete_network)(&net_guid, &mut err_doc) };
        let detail = unsafe { take_hcn_string(err_doc) };
        if hr < 0 {
            bail!("HcnDeleteNetwork failed (0x{:08x}): {detail}", hr as u32);
        }
        Ok(())
    }
}

/// Owned HNS endpoint that deletes itself on drop.
pub struct HnsEndpointLease {
    delete_endpoint: FnDeleteEndpoint,
    pub endpoint_id: String,
    pub network_id: String,
    endpoint_guid: [u8; 16],
}

impl Drop for HnsEndpointLease {
    fn drop(&mut self) {
        let mut err_doc: *mut u16 = ptr::null_mut();
        unsafe {
            (self.delete_endpoint)(&self.endpoint_guid, &mut err_doc);
            let _ = take_hcn_string(err_doc);
        }
    }
}
