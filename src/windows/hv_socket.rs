//! Hyper-V socket (`AF_HYPERV`) GUID addressing and WinSock2 transport,
//! re-exported from `arrowslit` so Win32 bindings are cross-checked against
//! `x86_64-pc-windows-msvc`.

// [spec:ars:req:arrowslit.guest.protocol]
pub use arrowslit::hv_socket::{HV_GUID_PARENT, HV_GUID_WILDCARD, HvAddr, hv_service_guid_bytes};
#[cfg(windows)]
pub use arrowslit::hv_socket::{HvListener, HvStream};
pub use arrowslit::parse_guid_bytes;

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.guest.protocol/test]
    #[test]
    fn hv_service_guid_encodes_mixed_endian_bytes() {
        let bytes = hv_service_guid_bytes(1022).unwrap();
        // 1022 = 0x000003fe -> little-endian Data1 = [0xfe, 0x03, 0x00, 0x00]
        assert_eq!(&bytes[0..4], &[0xfe, 0x03, 0x00, 0x00]);
        // Data2 = 0xfacb -> little-endian [0xcb, 0xfa]
        assert_eq!(&bytes[4..6], &[0xcb, 0xfa]);
        // Data3 = 0x11e6 -> little-endian [0xe6, 0x11]
        assert_eq!(&bytes[6..8], &[0xe6, 0x11]);
        // Data4 = big-endian bd58-64006a7986d3
        assert_eq!(
            &bytes[8..16],
            &[0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3]
        );
        assert!(hv_service_guid_bytes(0).is_err());
        assert!(HvAddr::new(HV_GUID_PARENT, 1021).is_ok());
        assert!(HvAddr::new("bad", 1021).is_err());
    }
}
