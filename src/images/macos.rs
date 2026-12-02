use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

mod bundle;
pub(super) use bundle::build;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub format_version: u32,
    pub hardware_model: String,
    pub minimum_host_version: String,
}

impl Metadata {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.format_version == 1, "unsupported macOS image format");
        version(&self.minimum_host_version).context("invalid minimum host macOS version")?;
        ensure!(
            !self.hardware_model.is_empty() && self.hardware_model.len() <= 16 * 1024,
            "invalid serialized hardware model length"
        );
        ensure!(
            !STANDARD.decode(&self.hardware_model)?.is_empty(),
            "empty hardware model"
        );
        Ok(())
    }

    pub fn check_host_version(&self, host: [u32; 3]) -> Result<()> {
        self.validate()?;
        ensure!(
            host >= version(&self.minimum_host_version)?,
            "image requires macOS {} or newer; host is {}.{}.{}",
            self.minimum_host_version,
            host[0],
            host[1],
            host[2]
        );
        Ok(())
    }
}

fn version(text: &str) -> Result<[u32; 3]> {
    let parts: Vec<_> = text.split('.').collect();
    ensure!(
        (2..=3).contains(&parts.len()),
        "expected major.minor[.patch]"
    );
    let mut version = [0; 3];
    for (number, part) in version.iter_mut().zip(parts) {
        ensure!(
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()),
            "invalid version component"
        );
        *number = part.parse()?;
    }
    ensure!(
        version[0] > 0,
        "version must have a positive major component"
    );
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Metadata {
        Metadata {
            format_version: 1,
            hardware_model: "AQ==".into(),
            minimum_host_version: "26.2".into(),
        }
    }

    // [spec:ars:req:crabapple.host.compatibility/test]
    #[test]
    fn minimum_host_version_uses_numeric_components() {
        let image = metadata();
        assert!(image.check_host_version([26, 1, 9]).is_err());
        assert!(image.check_host_version([26, 2, 0]).is_ok());
        assert!(image.check_host_version([26, 10, 0]).is_ok());
        assert!(image.check_host_version([27, 0, 0]).is_ok());
    }

    #[test]
    fn rejects_incomplete_and_unknown_metadata() {
        for field in ["", "26", "26.-1", "26.2.0.1", "26.2beta", "0.0"] {
            let mut image = metadata();
            image.minimum_host_version = field.into();
            assert!(image.validate().is_err(), "{field}");
        }
        let mut image = metadata();
        image.format_version = 2;
        assert!(image.validate().is_err());
        image.format_version = 1;
        image.hardware_model = "not base64".into();
        assert!(image.validate().is_err());
        assert!(serde_json::from_str::<Metadata>(r#"{"format_version":1}"#).is_err());
    }

    #[test]
    fn linux_image_metadata_keeps_its_original_format() {
        let json = r#"{"image":"example@sha256:abc","env":[]}"#;
        let metadata: crate::images::Meta = serde_json::from_str(json).unwrap();
        assert_eq!(metadata.macos, None);
        assert_eq!(serde_json::to_string(&metadata).unwrap(), json);
    }
}
