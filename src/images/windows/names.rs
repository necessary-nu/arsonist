//! The folders a container image's layers are stored in.

use anyhow::{Result, ensure};

use crate::registry::{sha256_hex, valid_digest};

/// Hex digits in a layer folder's name: 128 bits.
const LAYER_NAME_LEN: usize = 32;

/// The folder each layer of a container image is stored in, base first,
/// from the layers' manifest digests. HCS identifies a layer by its folder's
/// name, and a child layer is imported over its parents, holding
/// placeholders for their files, so a name stands for the layer and every
/// layer beneath it, as an OCI chain ID does: two images' layers share a
/// name only when they hold the same content over the same parents. The
/// digests, unlike the config's diff IDs, are checked on download.
// [spec:ars:req:arrowslit.images.windows-paths]
pub(crate) fn layer_names<'a>(digests: impl IntoIterator<Item = &'a str>) -> Result<Vec<String>> {
    let mut chain = String::new();
    digests
        .into_iter()
        .map(|digest| {
            ensure!(valid_digest(digest), "unsupported layer digest {digest:?}");
            chain = if chain.is_empty() {
                digest.to_string()
            } else {
                format!(
                    "sha256:{}",
                    sha256_hex(format!("{chain} {digest}").as_bytes())
                )
            };
            Ok(chain["sha256:".len()..][..LAYER_NAME_LEN].to_string())
        })
        .collect()
}

/// Refuses layer folder names that are not plain, distinct names: the
/// windows-kvm prep boot takes them on its command line, and images staged
/// before names followed content call their layers `layer-NNN`.
pub(crate) fn check_layer_names(names: &[String]) -> Result<()> {
    for (idx, name) in names.iter().enumerate() {
        ensure!(
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'-')),
            "{name:?} is not a layer folder name"
        );
        ensure!(
            !names[..idx].contains(name),
            "layer folder {name} is named twice"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const D0: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const D1: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const D2: &str = "sha256:00000000000000000000000000000000ffffffffffffffffffffffffffffffff";

    // [spec:ars:req:arrowslit.images.windows-paths/test]
    #[test]
    fn layer_folders_are_named_for_their_content() {
        let names = layer_names([D0, D1, D2]).unwrap();
        // The base is named by its own digest, each layer above by its
        // digest after its parents', as an OCI chain ID.
        assert_eq!(names[0], D0["sha256:".len()..][..32]);
        let chain1 = sha256_hex(format!("{D0} {D1}").as_bytes());
        assert_eq!(names[1], chain1[..32]);
        let chain2 = sha256_hex(format!("sha256:{chain1} {D2}").as_bytes());
        assert_eq!(names[2], chain2[..32]);
        check_layer_names(&names).unwrap();

        // Another image with the same layers below names them alike; the
        // same layer over other parents is another layer.
        assert_eq!(layer_names([D0, D1]).unwrap(), names[..2]);
        let elsewhere = layer_names([D2, D1]).unwrap();
        assert_ne!(elsewhere[1], names[1]);
        assert_ne!(layer_names([D1, D0]).unwrap()[1], names[1]);
        let ids: std::collections::HashSet<_> = names
            .iter()
            .chain(&elsewhere)
            .map(|name| arrowslit::hcs_schema::layer_guid_string(Path::new(name)))
            .collect();
        assert_eq!(ids.len(), 5);

        for bad in ["sha256:0123", "sha512:0123", "0123456789abcdef", ""] {
            assert!(layer_names([D0, bad]).is_err(), "{bad}");
        }
        check_layer_names(&["layer-000".into(), "layer-001".into()]).unwrap();
        for bad in [
            vec![String::new()],
            vec!["..".into()],
            vec![r"a\b".into()],
            vec!["Layer-000".into()],
            vec![".layer-000.blob".into()],
            vec!["a".repeat(65)],
            vec!["layer-000".into(), "layer-000".into()],
        ] {
            assert!(check_layer_names(&bad).is_err(), "{bad:?}");
        }
    }

    // [spec:ars:req:arrowslit.images.windows-paths/test]
    #[test]
    fn windows_layer_paths_fit_in_max_path() {
        use crate::images::{KeyForm, READABLE_KEY, WINDOWS_KEY};
        const STATE_DIR: &str = r"C:\ProgramData\arsonist\state";
        // The longest files outside the Files folders of the layers
        // nanoserver ltsc2025 and the .NET runtime image over it finalize
        // to. Those below UtilityVM\Files reach 213 characters further down,
        // past 260 under any state directory as under Docker's layer store,
        // and Hyper-V containers boot regardless.
        const OPENED: [&str; 5] = [
            "blank-base.vhdx",
            r"Hives\DEFAULTUSER_BASE",
            r"Hives\DefaultUser_Delta",
            r"UtilityVM\SystemTemplate.vhdx",
            r"UtilityVM\SystemTemplateBase.vhdx",
        ];
        let image = format!("ghcr.io/{}:{}@{D0}", "a".repeat(200), "T".repeat(128));
        let version = &D1["sha256:".len()..];
        let deepest = |form: KeyForm, layer: &str| {
            let layer = format!(
                r"{STATE_DIR}\images\{}\{version}\layers\{layer}",
                form.key(&image, crate::registry::Platform::WindowsAmd64)
            );
            OPENED
                .iter()
                .map(|file| format!(r"{layer}\{file}"))
                .max_by_key(String::len)
                .unwrap()
        };
        let layer = &layer_names([D0, D1, D2]).unwrap()[2];
        let path = deepest(WINDOWS_KEY, layer);
        assert!(
            path.ends_with(r"\UtilityVM\SystemTemplateBase.vhdx"),
            "{path}"
        );
        // MAX_PATH counts the terminating NUL.
        assert_eq!(path.len(), 209, "{path}");
        assert!(path.len() < 260);
        // The readable key and layer-NNN folders do not fit.
        assert!(deepest(READABLE_KEY, "layer-000").len() >= 260);

        #[cfg(windows)]
        {
            let config = crate::config::Config::parse(
                "[pools.a]\nimage = \"x\"\ncount = 0\nmemory = \"1G\"\n",
                Path::new("config.toml"),
                8,
            )
            .unwrap();
            assert_eq!(
                crate::images::image_dir(&config, &image, crate::registry::Platform::WindowsAmd64,),
                Path::new(STATE_DIR)
                    .join("images")
                    .join(WINDOWS_KEY.key(&image, crate::registry::Platform::WindowsAmd64))
            );
        }
    }
}
