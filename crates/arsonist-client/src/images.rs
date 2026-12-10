//! Images the daemon pulls with the host's registry credentials, and the
//! ones it has.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

const MAX_REFERENCE: usize = 512;

/// `POST /v1/images/pull`'s body.
// [spec:ars:req:sandbox.daemon.images]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    pub reference: String,
}

/// What a pull converted, and made current for its reference.
// [spec:ars:req:sandbox.daemon.images]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulledImage {
    /// The reference pulled, spelled out: `registry/repository:tag`.
    pub reference: String,
    /// The generation a run of `reference` boots, `registry/repository@sha256:…`.
    pub pinned: String,
    /// Whether the pull moved `reference` to a new generation.
    pub changed: bool,
    /// The kernel generation a Linux run boots, which a pull converts first
    /// when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
}

/// One installed image, as `GET /v1/images` lists it.
// [spec:ars:req:sandbox.daemon.images]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInfo {
    /// The reference its current generation was converted for; none for a
    /// generation converted before references were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub pinned: String,
    /// Published by `arsonist images import`, not pulled.
    #[serde(default)]
    pub local: bool,
}

/// Whether `reference` may go into a pull request: the daemon parses it,
/// but a reference with control characters could not be one.
pub fn validate_reference(reference: &str) -> Result<()> {
    ensure!(
        !reference.is_empty()
            && reference.len() <= MAX_REFERENCE
            && !reference
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "image reference {reference:?}: give 1..={MAX_REFERENCE} bytes without spaces or control characters"
    );
    Ok(())
}
