//! Offline release verification. Trust an independently provisioned Ed25519 public key;
//! authenticate the exact manifest bytes before interpreting any payload paths.
use crate::{
    local_fs::Directory, privileged::protocol::SUPPORTED_VERSIONS,
    repository::migrations::EXPECTED_SCHEMA_VERSION,
};
use openssl::{
    pkey::{Id, PKey},
    sha::Sha256,
    sign::Verifier,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, io::Read, path::Path};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u32,
    signature_algorithm: String,
    expected_schema_version: i64,
    runner_protocol_version: u16,
    files: Vec<Artifact>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: String,
    bytes: u64,
    sha256: String,
    category: Category,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Category {
    Binary,
    Frontend,
    ConfigExample,
    Other,
}

#[derive(Serialize)]
pub struct Verified {
    status: &'static str,
    verified_files: usize,
    expected_schema_version: i64,
    runner_protocol_version: u16,
    signature_algorithm: &'static str,
}

fn bounded_read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let (parent, name) =
        Directory::parent(path).map_err(|_| "verification input path is unsafe or unavailable")?;
    let file = parent
        .regular(&name)
        .map_err(|_| "verification input must be a regular file without links")?;
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read verification input")?;
    if data.len() as u64 > limit {
        return Err("verification input exceeds size limit");
    }
    Ok(data)
}
fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|p| !matches!(p, "" | "." | ".."))
}

// Check the entire staging tree as well: extra executables and unlisted links
// must not hitchhike beside authenticated artifacts. All reads stay below pinned FDs.
fn inventory(directory: &Directory, prefix: &str, files: &mut HashSet<String>) -> Result<()> {
    for entry in
        std::fs::read_dir(directory.fd_path()).map_err(|_| "cannot inspect release directory")?
    {
        let entry = entry.map_err(|_| "cannot inspect release entry")?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("invalid release path")?;
        let relative = format!("{prefix}{name}");
        if !valid_path(&relative) {
            return Err("invalid release path");
        }
        let kind = entry
            .file_type()
            .map_err(|_| "cannot inspect release entry")?;
        if kind.is_dir() {
            let child = directory
                .child(name.as_ref())
                .map_err(|_| "release directory is unsafe")?;
            inventory(&child, &format!("{relative}/"), files)?;
        } else {
            directory
                .regular(name.as_ref())
                .map_err(|_| "release entry is unsafe")?;
            files.insert(relative);
        }
    }
    Ok(())
}

pub fn verify(
    manifest: &Path,
    root: &Path,
    pubkey: &Path,
    signature: Option<&Path>,
) -> Result<Verified> {
    let default_sig = {
        let mut name = manifest.as_os_str().to_os_string();
        name.push(".sig");
        std::path::PathBuf::from(name)
    };
    let manifest_path = crate::local_fs::absolute(manifest).map_err(|_| "unsafe manifest path")?;
    let signature_path = crate::local_fs::absolute(signature.unwrap_or(&default_sig))
        .map_err(|_| "unsafe signature path")?;
    let data = bounded_read(manifest, MAX_MANIFEST)?;
    let sig = bounded_read(signature.unwrap_or(&default_sig), 64)?;
    if sig.len() != 64 {
        return Err("invalid Ed25519 signature length");
    }
    let public = bounded_read(pubkey, 16 * 1024)?;
    let key = PKey::public_key_from_pem(&public).map_err(|_| "invalid release public key")?;
    if key.id() != Id::ED25519 {
        return Err("release public key must be Ed25519");
    }
    let valid = Verifier::new_without_digest(&key)
        .and_then(|mut verifier| verifier.verify_oneshot(&sig, &data))
        .map_err(|_| "release signature verification failed")?;
    if !valid {
        return Err("release signature verification failed");
    }
    let manifest: Manifest =
        serde_json::from_slice(&data).map_err(|_| "invalid release manifest structure")?;
    if manifest.format_version != 1 || manifest.signature_algorithm != "ed25519" {
        return Err("unsupported release format or signature algorithm");
    }
    if manifest.expected_schema_version != EXPECTED_SCHEMA_VERSION {
        return Err("release schema version mismatch");
    }
    if !SUPPORTED_VERSIONS.contains(&manifest.runner_protocol_version) {
        return Err("release runner protocol version mismatch");
    }
    if manifest.files.is_empty() {
        return Err("empty release manifest");
    }
    let root = Directory::open(root).map_err(|_| "release root is unsafe or unavailable")?;
    let mut seen = HashSet::new();
    for artifact in &manifest.files {
        if !valid_path(&artifact.path) || !seen.insert(&artifact.path) {
            return Err("unsafe or duplicate release path");
        }
        if artifact.sha256.len() != 64
            || !artifact
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid release digest");
        }
        let _category = &artifact.category;
        let mut directory = None;
        let mut parts = artifact.path.split('/').peekable();
        while let Some(part) = parts.next() {
            let parent = directory.as_ref().unwrap_or(&root);
            if parts.peek().is_some() {
                directory = Some(
                    parent
                        .child(part.as_ref())
                        .map_err(|_| "release path is unsafe or missing")?,
                );
                continue;
            }
            let mut file = parent
                .regular(part.as_ref())
                .map_err(|_| "release file is unsafe or missing")?;
            if file
                .metadata()
                .map_err(|_| "cannot inspect release file")?
                .len()
                != artifact.bytes
            {
                return Err("release file size mismatch");
            }
            let mut hash = Sha256::new();
            let mut total = 0u64;
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let n = file
                    .read(&mut buffer)
                    .map_err(|_| "cannot read release file")?;
                if n == 0 {
                    break;
                }
                total = total
                    .checked_add(n as u64)
                    .ok_or("release file size overflow")?;
                if total > artifact.bytes {
                    return Err("release file size mismatch");
                }
                hash.update(&buffer[..n]);
            }
            let digest: String = hash.finish().iter().map(|b| format!("{b:02x}")).collect();
            if total != artifact.bytes || digest != artifact.sha256 {
                return Err("release file digest mismatch");
            }
        }
    }
    let mut actual = HashSet::new();
    inventory(&root, "", &mut actual)?;
    for sidecar in [&manifest_path, &signature_path] {
        if let Ok(relative) = sidecar.strip_prefix(&root.path) {
            if let Some(relative) = relative.to_str() {
                actual.remove(relative);
            }
        }
    }
    if actual.len() != seen.len() || actual.iter().any(|path| !seen.contains(path)) {
        return Err("release inventory contains unlisted or missing files");
    }
    Ok(Verified {
        status: "verified",
        verified_files: manifest.files.len(),
        expected_schema_version: EXPECTED_SCHEMA_VERSION,
        runner_protocol_version: manifest.runner_protocol_version,
        signature_algorithm: "ed25519",
    })
}
