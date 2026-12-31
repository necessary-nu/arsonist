//! How arsonist names images: registry references, and `local/` names for
//! images this host was given.

use anyhow::{Result, bail, ensure};

use crate::registry::Reference;

pub const LOCAL_PREFIX: &str = "local/";

// [spec:ars:sem:images.local.reference]
pub fn is_local(image: &str) -> bool {
    image.starts_with(LOCAL_PREFIX)
}

/// Refuse anything but `local/NAME[:TAG]`, whose name and tag follow the
/// registry reference syntax.
// [spec:ars:sem:images.local.reference]
pub fn check_local(image: &str) -> Result<()> {
    ensure!(
        is_local(image),
        "{image} is not a local image; local images are named {LOCAL_PREFIX}NAME[:TAG]"
    );
    let reference = Reference::parse(image)?;
    ensure!(
        reference.digest.is_none(),
        "{image}: a local image has no digest"
    );
    Ok(())
}

/// A registry image with its registry and repository spelled out, `latest`
/// when it names neither tag nor digest, and its digest kept; a local image
/// as written.
// [spec:ars:def:images.versions.directory+3]
pub fn canonical_reference(image: &str) -> Result<String> {
    if is_local(image) {
        check_local(image)?;
        return Ok(image.to_string());
    }
    let mut reference = Reference::parse(image)?;
    if reference.tag.is_none() && reference.digest.is_none() {
        reference.tag = Some("latest".into());
    }
    Ok(reference.to_string())
}

/// Refuses a registry image unless it names a `sha256` digest, and refuses
/// `local/` references.
// [spec:ars:req:stack.images]
pub fn check_pinned(image: &str) -> Result<()> {
    pinned_digest(image).map(drop)
}

// [spec:ars:req:stack.images]
pub fn pinned_digest(image: &str) -> Result<String> {
    ensure!(
        !is_local(image),
        "{image} is a local image; stacks pull every image from a registry by digest"
    );
    let reference = Reference::parse(image)?;
    let Some(digest) = reference.digest else {
        bail!(
            "{image} must name the image by digest, as in {}@sha256:<64 hex digits>",
            reference.name()
        );
    };
    Ok(digest)
}
