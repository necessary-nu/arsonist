//! OCI Distribution Spec uploads: blob existence checks, cross-repository
//! blob mounting, monolithic uploads, manifest puts, and atomic multi-platform
//! tagging ([spec:ars:req:build.push]).

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use ureq::Body;
use ureq::http::Response;

use super::{Challenge, Client, Reference, check_digest, scheme_for_host, sha256_hex};

/// Where the bytes of a blob to upload live.
#[derive(Debug, Clone)]
pub enum BlobSource {
    Bytes(Vec<u8>),
    File(PathBuf),
}

impl BlobSource {
    fn read_all(&self) -> Result<Vec<u8>> {
        match self {
            Self::Bytes(b) => Ok(b.clone()),
            Self::File(path) => {
                fs::read(path).with_context(|| format!("reading {}", path.display()))
            }
        }
    }
}

/// One blob (layer or config) to ensure exists in a destination repository.
#[derive(Debug, Clone)]
pub struct PushBlob {
    pub digest: String,
    pub size: u64,
    pub source: BlobSource,
    /// Optional source repository on the same registry host for cross-repo
    /// blob mounting (`?mount=<digest>&from=<repo>`).
    pub mount_from: Option<String>,
}

/// One platform's finished image ready to upload.
#[derive(Debug, Clone)]
pub struct PlatformImage {
    pub platform: String,
    pub blobs: Vec<PushBlob>,
    pub manifest_media_type: String,
    pub manifest_bytes: Vec<u8>,
    pub manifest_digest: String,
    /// True once the image's `check` (if any) has passed.
    pub checked: bool,
}

/// Multi-platform OCI image index manifest.
#[derive(Debug, Clone)]
pub struct IndexPayload {
    pub media_type: String,
    pub bytes: Vec<u8>,
    pub digest: String,
}

/// How a single blob was made available in the destination repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadOutcome {
    AlreadyPresent,
    Mounted,
    Uploaded,
}

/// Summary of an atomic image push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReport {
    pub uploaded_blobs: usize,
    pub mounted_blobs: usize,
    pub skipped_blobs: usize,
    pub tagged: Vec<String>,
}

impl Client {
    fn scope_key(r: &Reference, scope: &str) -> String {
        format!("{}|{scope}", r.api_host())
    }

    fn pull_scope(r: &Reference) -> String {
        format!("repository:{}:pull", r.repository)
    }

    fn push_scope(r: &Reference) -> String {
        format!("repository:{}:pull,push", r.repository)
    }

    fn mount_scope(r: &Reference, from_repo: &str) -> String {
        format!(
            "repository:{}:pull,push repository:{from_repo}:pull",
            r.repository
        )
    }

    /// Execute one registry HTTP call with repository-scoped bearer/basic auth
    /// retry on a single `401` challenge.
    // [spec:ars:req:build.push]
    fn call_scoped<F>(
        &mut self,
        r: &Reference,
        scope: &str,
        label: &str,
        mut send: F,
    ) -> Result<Response<Body>>
    where
        F: FnMut(&ureq::Agent, Option<&str>) -> std::result::Result<Response<Body>, ureq::Error>,
    {
        let key = Self::scope_key(r, scope);
        let mut challenged = false;
        loop {
            let auth = self.authorizations.get(&key).cloned();
            let resp = send(&self.agent, auth.as_deref()).with_context(|| label.to_owned())?;
            if resp.status() == 401 && !challenged {
                let header = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .with_context(|| format!("{label}: 401 without WWW-Authenticate header"))?;
                let challenge = Challenge::parse(header)?;
                let authorization = self.authorize_for_scope(r, &challenge, scope)?;
                self.authorizations.insert(key.clone(), authorization);
                challenged = true;
                continue;
            }
            return Ok(resp);
        }
    }

    /// Check whether `digest` already exists in `r.repository`.
    // [spec:ars:req:build.push]
    pub fn blob_exists(&mut self, r: &Reference, digest: &str) -> Result<bool> {
        let url = Self::blob_url(r, digest);
        let scope = Self::pull_scope(r);
        let mut resp = self.call_scoped(r, &scope, &format!("HEAD {url}"), |agent, auth| {
            let mut req = agent.head(&url);
            if let Some(a) = auth {
                req = req.header("Authorization", a);
            }
            req.call()
        })?;
        match resp.status().as_u16() {
            200 => Ok(true),
            404 => Ok(false),
            code => {
                let body = read_error_body(&mut resp);
                bail!("HEAD {url}: HTTP {code}: {body}");
            }
        }
    }

    /// Fetch raw manifest bytes for `reference`, returning `Ok(None)` on 404.
    pub fn get_manifest_optional(
        &mut self,
        r: &Reference,
        reference: &str,
        accept: &str,
    ) -> Result<Option<(Vec<u8>, String)>> {
        let url = format!(
            "{}://{}/v2/{}/manifests/{reference}",
            scheme_for_host(r.api_host()),
            r.api_host(),
            r.repository
        );
        let scope = Self::pull_scope(r);
        let mut resp = self.call_scoped(r, &scope, &format!("GET {url}"), |agent, auth| {
            let mut req = agent.get(&url).header("Accept", accept);
            if let Some(a) = auth {
                req = req.header("Authorization", a);
            }
            req.call()
        })?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let body = read_error_body(&mut resp);
            bail!("GET {url}: HTTP {}: {body}", resp.status());
        }
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(super::MAX_MANIFEST_BYTES)
            .read_to_vec()
            .with_context(|| format!("reading {url}"))?;
        let actual = sha256_hex(&bytes);
        if reference.starts_with("sha256:") {
            check_digest(&url, reference, &actual)?;
        }
        Ok(Some((bytes, format!("sha256:{actual}"))))
    }

    /// Ensure `blob` exists in `r.repository`, skipping if present, attempting
    /// cross-repository mount when `blob.mount_from` is set, and uploading
    /// monolithically otherwise.
    // [spec:ars:req:build.push]
    pub fn ensure_blob(&mut self, r: &Reference, blob: &PushBlob) -> Result<UploadOutcome> {
        if self.blob_exists(r, &blob.digest)? {
            return Ok(UploadOutcome::AlreadyPresent);
        }

        let origin = format!("{}://{}", scheme_for_host(r.api_host()), r.api_host());
        let mut upload_location: Option<String> = None;

        if let Some(from_repo) = &blob.mount_from
            && from_repo != &r.repository
        {
            let mount_url = format!(
                "{origin}/v2/{}/blobs/uploads/?mount={}&from={}",
                r.repository, blob.digest, from_repo
            );
            let scope = Self::mount_scope(r, from_repo);
            let mut resp =
                self.call_scoped(r, &scope, &format!("POST {mount_url}"), |agent, auth| {
                    let mut req = agent.post(&mount_url);
                    if let Some(a) = auth {
                        req = req.header("Authorization", a);
                    }
                    req.send_empty()
                })?;
            match resp.status().as_u16() {
                201 => return Ok(UploadOutcome::Mounted),
                202 => {
                    if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok())
                    {
                        upload_location = Some(resolve_location(&origin, loc));
                    }
                }
                code => {
                    let body = read_error_body(&mut resp);
                    bail!("POST {mount_url}: HTTP {code}: {body}");
                }
            }
        }

        let scope = Self::push_scope(r);
        let location = match upload_location {
            Some(loc) => loc,
            None => {
                let start_url = format!("{origin}/v2/{}/blobs/uploads/", r.repository);
                let mut resp =
                    self.call_scoped(r, &scope, &format!("POST {start_url}"), |agent, auth| {
                        let mut req = agent.post(&start_url);
                        if let Some(a) = auth {
                            req = req.header("Authorization", a);
                        }
                        req.send_empty()
                    })?;
                if resp.status().as_u16() != 202 {
                    let body = read_error_body(&mut resp);
                    bail!("POST {start_url}: HTTP {}: {body}", resp.status());
                }
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .with_context(|| format!("POST {start_url}: missing Location header"))?;
                resolve_location(&origin, loc)
            }
        };

        let sep = if location.contains('?') { '&' } else { '?' };
        let put_url = format!("{location}{sep}digest={}", blob.digest);
        let bytes = blob.source.read_all()?;
        ensure!(
            bytes.len() as u64 == blob.size,
            "blob {} length {} does not match expected {}",
            blob.digest,
            bytes.len(),
            blob.size
        );
        check_digest(&put_url, &blob.digest, &sha256_hex(&bytes))?;

        let mut resp = self.call_scoped(r, &scope, &format!("PUT {put_url}"), |agent, auth| {
            let mut req = agent
                .put(&put_url)
                .header("Content-Type", "application/octet-stream");
            if let Some(a) = auth {
                req = req.header("Authorization", a);
            }
            req.send(bytes.as_slice())
        })?;
        if !matches!(resp.status().as_u16(), 201 | 202) {
            let body = read_error_body(&mut resp);
            bail!("PUT {put_url}: HTTP {}: {body}", resp.status());
        }
        Ok(UploadOutcome::Uploaded)
    }

    /// Upload a manifest or index at `reference` (a digest or tag).
    // [spec:ars:req:build.push]
    pub fn put_manifest(
        &mut self,
        r: &Reference,
        reference: &str,
        media_type: &str,
        body: &[u8],
    ) -> Result<String> {
        let url = format!(
            "{}://{}/v2/{}/manifests/{reference}",
            scheme_for_host(r.api_host()),
            r.api_host(),
            r.repository
        );
        let expected_digest = format!("sha256:{}", sha256_hex(body));
        if reference.starts_with("sha256:") {
            check_digest(&url, reference, &expected_digest[7..])?;
        }
        let scope = Self::push_scope(r);
        let mut resp = self.call_scoped(r, &scope, &format!("PUT {url}"), |agent, auth| {
            let mut req = agent.put(&url).header("Content-Type", media_type);
            if let Some(a) = auth {
                req = req.header("Authorization", a);
            }
            req.send(body)
        })?;
        if !matches!(resp.status().as_u16(), 200 | 201) {
            let err = read_error_body(&mut resp);
            bail!("PUT {url}: HTTP {}: {err}", resp.status());
        }
        if let Some(dcd) = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            && dcd != expected_digest
        {
            bail!("PUT {url}: registry returned digest {dcd}, expected {expected_digest}");
        }
        Ok(expected_digest)
    }

    /// Download a blob into memory with repository-scoped auth and verify its
    /// SHA-256 digest.
    pub fn get_blob_bytes(
        &mut self,
        r: &Reference,
        digest: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let url = Self::blob_url(r, digest);
        let scope = Self::pull_scope(r);
        let mut resp = self.call_scoped(r, &scope, &format!("GET {url}"), |agent, auth| {
            let mut req = agent.get(&url);
            if let Some(a) = auth {
                req = req.header("Authorization", a);
            }
            req.call()
        })?;
        if !resp.status().is_success() {
            let body = read_error_body(&mut resp);
            bail!("GET {url}: HTTP {}: {body}", resp.status());
        }
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(max_bytes)
            .read_to_vec()
            .with_context(|| format!("reading {url}"))?;
        check_digest(&url, digest, &sha256_hex(&bytes))?;
        Ok(bytes)
    }
}

/// Push all platforms of an image to every target name atomically:
/// 1. Refuse immediately if any platform's check has not passed.
/// 2. Upload/mount all blobs and put each platform manifest by digest into
///    every target repository before setting any tag.
/// 3. Set all target tags last, only once every platform is uploaded.
// [spec:ars:req:build.push]
pub fn push_image(
    client: &mut Client,
    platforms: &[PlatformImage],
    index: Option<&IndexPayload>,
    targets: &[Reference],
) -> Result<PushReport> {
    ensure!(
        !platforms.is_empty(),
        "cannot push an image with no platforms"
    );
    ensure!(
        !targets.is_empty(),
        "cannot push without at least one target name"
    );
    for p in platforms {
        ensure!(
            p.checked,
            "refusing to push: check did not pass for platform {}",
            p.platform
        );
    }
    if platforms.len() > 1 {
        ensure!(
            index.is_some(),
            "multi-platform push requires an OCI image index"
        );
    }

    // Deduplicate destination repositories so blobs and digest-manifests are
    // uploaded once per repository even when several tags share a repository.
    let mut repos: Vec<Reference> = Vec::new();
    let mut seen_repos: HashSet<String> = HashSet::new();
    for target in targets {
        let key = target.name();
        if seen_repos.insert(key) {
            repos.push(Reference {
                registry: target.registry.clone(),
                repository: target.repository.clone(),
                tag: None,
                digest: None,
            });
        }
    }

    let mut report = PushReport {
        uploaded_blobs: 0,
        mounted_blobs: 0,
        skipped_blobs: 0,
        tagged: Vec::new(),
    };

    // Upload missing blobs and digest-pinned manifests into every destination
    // repository first; any error here leaves all tags untouched.
    for repo in &repos {
        let mut repo_blobs_done: HashSet<String> = HashSet::new();
        for plat in platforms {
            for blob in &plat.blobs {
                if !repo_blobs_done.insert(blob.digest.clone()) {
                    continue;
                }
                match client.ensure_blob(repo, blob)? {
                    UploadOutcome::AlreadyPresent => report.skipped_blobs += 1,
                    UploadOutcome::Mounted => report.mounted_blobs += 1,
                    UploadOutcome::Uploaded => report.uploaded_blobs += 1,
                }
            }
            // For multi-platform images, put each platform manifest by digest
            // before publishing the index under any tag.
            if index.is_some() {
                client.put_manifest(
                    repo,
                    &plat.manifest_digest,
                    &plat.manifest_media_type,
                    &plat.manifest_bytes,
                )?;
            }
        }
    }

    // Set every target tag last, after all platforms and blobs are in place.
    let (top_media_type, top_bytes) = match index {
        Some(idx) => (idx.media_type.as_str(), idx.bytes.as_slice()),
        None => (
            platforms[0].manifest_media_type.as_str(),
            platforms[0].manifest_bytes.as_slice(),
        ),
    };
    for target in targets {
        let tag = target.tag.as_deref().unwrap_or("latest");
        client.put_manifest(target, tag, top_media_type, top_bytes)?;
        report.tagged.push(format!("{}:{tag}", target.name()));
    }

    Ok(report)
}

fn resolve_location(origin: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_owned()
    } else if location.starts_with('/') {
        format!("{origin}{location}")
    } else {
        format!("{origin}/{location}")
    }
}

fn read_error_body(resp: &mut Response<Body>) -> String {
    resp.body_mut()
        .with_config()
        .limit(4096)
        .lossy_utf8(true)
        .read_to_string()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use anyhow::ensure;

    use super::*;
    use crate::registry::{Credential, Credentials, Platform};

    #[derive(Default)]
    struct MockState {
        blobs: HashMap<(String, String), Vec<u8>>,
        manifests: HashMap<(String, String), Vec<u8>>,
        events: Vec<String>,
        requested_scopes: Vec<String>,
        fail_manifest_digest: Option<String>,
    }

    fn start_mock_registry(state: Arc<Mutex<MockState>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let origin_clone = origin.clone();

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&state);
                let origin = origin_clone.clone();
                thread::spawn(move || handle_conn(stream, &state, &origin));
            }
        });

        format!("{addr}")
    }

    fn handle_conn(mut stream: std::net::TcpStream, state: &Arc<Mutex<MockState>>, origin: &str) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        loop {
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                break;
            }
            let mut parts = req_line.split_whitespace();
            let Some(method) = parts.next() else { break };
            let Some(target) = parts.next() else { break };

            let mut headers = HashMap::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            let content_len: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_len];
            if content_len > 0 && reader.read_exact(&mut body).is_err() {
                break;
            }

            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let qparams: HashMap<&str, &str> =
                query.split('&').filter_map(|p| p.split_once('=')).collect();

            if path == "/token" {
                let scope = qparams
                    .get("scope")
                    .copied()
                    .unwrap_or("")
                    .replace("%3A", ":")
                    .replace("%3a", ":")
                    .replace("%2F", "/")
                    .replace("%2f", "/")
                    .replace("%2C", ",")
                    .replace("%2c", ",")
                    .replace("%20", " ")
                    .replace('+', " ");
                state.lock().unwrap().requested_scopes.push(scope.clone());
                let resp_body = format!(r#"{{"token":"tok:{scope}"}}"#);
                write_resp(
                    &mut stream,
                    200,
                    "OK",
                    &[("Content-Type", "application/json")],
                    resp_body.as_bytes(),
                );
                continue;
            }

            let Some(rest) = path.strip_prefix("/v2/") else {
                write_resp(&mut stream, 404, "Not Found", &[], b"");
                continue;
            };

            let auth = headers.get("authorization").map(String::as_str);

            if let Some((repo, digest)) = rest.split_once("/blobs/")
                && !digest.starts_with("uploads")
            {
                let needed = format!("repository:{repo}:pull");
                if auth != Some(&format!("Bearer tok:{needed}")) {
                    let hdr =
                        format!(r#"Bearer realm="{origin}/token",service="mock",scope="{needed}""#);
                    write_resp(
                        &mut stream,
                        401,
                        "Unauthorized",
                        &[("WWW-Authenticate", &hdr)],
                        b"",
                    );
                    continue;
                }
                let st = state.lock().unwrap();
                if st.blobs.contains_key(&(repo.to_owned(), digest.to_owned())) {
                    write_resp(&mut stream, 200, "OK", &[], b"");
                } else {
                    write_resp(&mut stream, 404, "Not Found", &[], b"");
                }
                continue;
            }

            if let Some((repo, tail)) = rest.split_once("/blobs/uploads/") {
                if method == "POST" && tail.is_empty() {
                    if let (Some(digest), Some(from)) = (qparams.get("mount"), qparams.get("from"))
                    {
                        let needed = format!("repository:{repo}:pull,push repository:{from}:pull");
                        if auth != Some(&format!("Bearer tok:{needed}")) {
                            let hdr = format!(
                                r#"Bearer realm="{origin}/token",service="mock",scope="{needed}""#
                            );
                            write_resp(
                                &mut stream,
                                401,
                                "Unauthorized",
                                &[("WWW-Authenticate", &hdr)],
                                b"",
                            );
                            continue;
                        }
                        let mut st = state.lock().unwrap();
                        if let Some(data) = st
                            .blobs
                            .get(&((*from).to_owned(), (*digest).to_owned()))
                            .cloned()
                        {
                            st.blobs
                                .insert((repo.to_owned(), (*digest).to_owned()), data);
                            st.events.push(format!("mount:{repo}:{digest}:from:{from}"));
                            write_resp(&mut stream, 201, "Created", &[], b"");
                            continue;
                        }
                        let loc = format!("/v2/{repo}/blobs/uploads/u1");
                        write_resp(&mut stream, 202, "Accepted", &[("Location", &loc)], b"");
                        continue;
                    }
                    let needed = format!("repository:{repo}:pull,push");
                    if auth != Some(&format!("Bearer tok:{needed}")) {
                        let hdr = format!(
                            r#"Bearer realm="{origin}/token",service="mock",scope="{needed}""#
                        );
                        write_resp(
                            &mut stream,
                            401,
                            "Unauthorized",
                            &[("WWW-Authenticate", &hdr)],
                            b"",
                        );
                        continue;
                    }
                    let loc = format!("/v2/{repo}/blobs/uploads/u1");
                    write_resp(&mut stream, 202, "Accepted", &[("Location", &loc)], b"");
                    continue;
                }
                if method == "PUT" {
                    let needed = format!("repository:{repo}:pull,push");
                    if auth != Some(&format!("Bearer tok:{needed}")) {
                        let hdr = format!(
                            r#"Bearer realm="{origin}/token",service="mock",scope="{needed}""#
                        );
                        write_resp(
                            &mut stream,
                            401,
                            "Unauthorized",
                            &[("WWW-Authenticate", &hdr)],
                            b"",
                        );
                        continue;
                    }
                    let digest = qparams.get("digest").copied().unwrap_or("");
                    let mut st = state.lock().unwrap();
                    st.blobs.insert((repo.to_owned(), digest.to_owned()), body);
                    st.events.push(format!("upload:{repo}:{digest}"));
                    write_resp(&mut stream, 201, "Created", &[], b"");
                    continue;
                }
            }

            if let Some((repo, reference)) = rest.split_once("/manifests/")
                && method == "PUT"
            {
                let needed = format!("repository:{repo}:pull,push");
                if auth != Some(&format!("Bearer tok:{needed}")) {
                    let hdr =
                        format!(r#"Bearer realm="{origin}/token",service="mock",scope="{needed}""#);
                    write_resp(
                        &mut stream,
                        401,
                        "Unauthorized",
                        &[("WWW-Authenticate", &hdr)],
                        b"",
                    );
                    continue;
                }
                let mut st = state.lock().unwrap();
                if st.fail_manifest_digest.as_deref() == Some(reference) {
                    write_resp(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &[],
                        b"injected failure",
                    );
                    continue;
                }
                let dcd = format!("sha256:{}", sha256_hex(&body));
                st.manifests
                    .insert((repo.to_owned(), reference.to_owned()), body);
                st.events.push(format!("manifest:{repo}:{reference}"));
                write_resp(
                    &mut stream,
                    201,
                    "Created",
                    &[("Docker-Content-Digest", &dcd)],
                    b"",
                );
                continue;
            }

            write_resp(&mut stream, 404, "Not Found", &[], b"");
        }
    }

    fn write_resp(
        stream: &mut std::net::TcpStream,
        code: u16,
        reason: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) {
        let mut out = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let _ = stream.write_all(out.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    // [spec:ars:req:build.push/test]
    #[test]
    fn push_mounts_scopes_creds_and_tags_atomically() -> Result<()> {
        struct PushFacts {
            skipped_existing: bool,
            mounted_cross_repo: bool,
            uploaded_new: bool,
            tags_set_after_all_digests: bool,
            unchecked_refused: bool,
            failed_push_left_old_tag_intact: bool,
            all_scopes_repo_specific: bool,
        }
        fn produce() -> PushFacts {
            let state = Arc::new(Mutex::new(MockState::default()));
            let existing_bytes = b"already-there".to_vec();
            let existing_digest = format!("sha256:{}", sha256_hex(&existing_bytes));
            let mount_bytes = b"from-other-repo".to_vec();
            let mount_digest = format!("sha256:{}", sha256_hex(&mount_bytes));
            let new_bytes = b"brand-new-layer".to_vec();
            let new_digest = format!("sha256:{}", sha256_hex(&new_bytes));

            {
                let mut st = state.lock().unwrap();
                st.blobs.insert(
                    ("app/img".into(), existing_digest.clone()),
                    existing_bytes.clone(),
                );
                st.blobs.insert(
                    ("base/lib".into(), mount_digest.clone()),
                    mount_bytes.clone(),
                );
                st.manifests
                    .insert(("app/img".into(), "v1".into()), b"old-manifest".to_vec());
            }

            let host = start_mock_registry(Arc::clone(&state));
            let mut creds = Credentials::default();
            creds.set(
                &host,
                Credential {
                    username: "u".into(),
                    password: "p".into(),
                },
            );
            let mut client = Client::new(creds, Platform::LinuxAmd64);

            let m1_bytes = br#"{"schemaVersion":2,"plat":"amd64"}"#.to_vec();
            let m1_digest = format!("sha256:{}", sha256_hex(&m1_bytes));
            let m2_bytes = br#"{"schemaVersion":2,"plat":"arm64"}"#.to_vec();
            let m2_digest = format!("sha256:{}", sha256_hex(&m2_bytes));
            let idx_bytes = br#"{"schemaVersion":2,"manifests":[]}"#.to_vec();
            let idx_digest = format!("sha256:{}", sha256_hex(&idx_bytes));

            let p1 = PlatformImage {
                platform: "linux/amd64".into(),
                blobs: vec![
                    PushBlob {
                        digest: existing_digest,
                        size: existing_bytes.len() as u64,
                        source: BlobSource::Bytes(existing_bytes),
                        mount_from: None,
                    },
                    PushBlob {
                        digest: mount_digest,
                        size: mount_bytes.len() as u64,
                        source: BlobSource::Bytes(mount_bytes),
                        mount_from: Some("base/lib".into()),
                    },
                ],
                manifest_media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: m1_bytes,
                manifest_digest: m1_digest.clone(),
                checked: true,
            };
            let p2 = PlatformImage {
                platform: "linux/arm64".into(),
                blobs: vec![PushBlob {
                    digest: new_digest,
                    size: new_bytes.len() as u64,
                    source: BlobSource::Bytes(new_bytes),
                    mount_from: None,
                }],
                manifest_media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: m2_bytes,
                manifest_digest: m2_digest.clone(),
                checked: true,
            };
            let idx = IndexPayload {
                media_type: "application/vnd.oci.image.index.v1+json".into(),
                bytes: idx_bytes,
                digest: idx_digest,
            };
            let targets = vec![
                Reference::parse(&format!("{host}/app/img:v1")).unwrap(),
                Reference::parse(&format!("{host}/app/img:extra")).unwrap(),
            ];

            // 1. Unchecked platform must be refused before any write.
            let mut unchecked_p2 = p2.clone();
            unchecked_p2.checked = false;
            let unchecked_refused = push_image(
                &mut client,
                &[p1.clone(), unchecked_p2],
                Some(&idx),
                &targets,
            )
            .is_err();

            // 2. Failure during second platform manifest must leave existing tag `v1` intact.
            state.lock().unwrap().fail_manifest_digest = Some(m2_digest.clone());
            let fail_res = push_image(&mut client, &[p1.clone(), p2.clone()], Some(&idx), &targets);
            let failed_push_left_old_tag_intact = fail_res.is_err()
                && state
                    .lock()
                    .unwrap()
                    .manifests
                    .get(&("app/img".into(), "v1".into()))
                    == Some(&b"old-manifest".to_vec());

            // 3. Clean run succeeds: skips existing, mounts cross-repo, uploads new, tags last.
            {
                let mut st = state.lock().unwrap();
                st.fail_manifest_digest = None;
                st.events.clear();
                // Remove mounted and uploaded blobs from app/img so we verify all three paths fresh.
                st.blobs
                    .retain(|(repo, d), _| !(repo == "app/img" && d != &p1.blobs[0].digest));
            }
            let report = push_image(&mut client, &[p1, p2], Some(&idx), &targets).unwrap();
            let st = state.lock().unwrap();
            let last_two = &st.events[st.events.len().saturating_sub(2)..];
            let tags_set_after_all_digests = last_two
                == ["manifest:app/img:v1", "manifest:app/img:extra"]
                && st
                    .events
                    .iter()
                    .any(|e| e == &format!("manifest:app/img:{m1_digest}"))
                && st
                    .events
                    .iter()
                    .any(|e| e == &format!("manifest:app/img:{m2_digest}"));
            let all_scopes_repo_specific = !st.requested_scopes.is_empty()
                && st
                    .requested_scopes
                    .iter()
                    .all(|s| s.starts_with("repository:app/img:") && !s.contains('*'));

            PushFacts {
                skipped_existing: report.skipped_blobs == 1,
                mounted_cross_repo: report.mounted_blobs == 1,
                uploaded_new: report.uploaded_blobs == 1,
                tags_set_after_all_digests,
                unchecked_refused,
                failed_push_left_old_tag_intact,
                all_scopes_repo_specific,
            }
        }
        fn check(
            PushFacts {
                skipped_existing,
                mounted_cross_repo,
                uploaded_new,
                tags_set_after_all_digests,
                unchecked_refused,
                failed_push_left_old_tag_intact,
                all_scopes_repo_specific,
            }: PushFacts,
        ) -> Result<()> {
            ensure!(skipped_existing);
            ensure!(mounted_cross_repo);
            ensure!(uploaded_new);
            ensure!(tags_set_after_all_digests);
            ensure!(unchecked_refused);
            ensure!(failed_push_left_old_tag_intact);
            ensure!(all_scopes_repo_specific);
            Ok(())
        }
        check(produce())
    }
}
