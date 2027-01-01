//! Ed25519 package signing helpers backed by the core-store envelope contract.
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use sparkflow_core_store::{
    CapabilityClaim, PackageManifest, PermissionEscalationDiff, SignedPackageEnvelope, StaticIndex,
    StoreError, TrustedKeyring,
};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use thiserror::Error;

pub const TOOL_NAME: &str = "sparkflow-package-signer";
pub const CORE_STORE_CRATE: &str = sparkflow_core_store::CRATE_NAME;
pub type CapabilityClaimData = CapabilityClaim;
pub type PackageManifestData = PackageManifest;
pub type PackageEnvelopeData = SignedPackageEnvelope;
pub type PermissionDiffData = PermissionEscalationDiff;

#[derive(Debug, Error)]
pub enum SigningError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("invalid key: {0}")]
    Key(String),
    #[error("invalid package: {0}")]
    Package(String),
    #[error("invalid hex: {0}")]
    Hex(String),
    #[error("signature verification failed")]
    Verification,
    #[error("hash mismatch: {0}")]
    HashMismatch(String),
    #[error("usage: {0}")]
    Usage(String),
}

pub fn generate_keypair() -> Result<(String, String), SigningError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| SigningError::Key(e.to_string()))?;
    let key = SigningKey::from_bytes(&bytes);
    Ok((
        hex::encode(bytes),
        hex::encode(key.verifying_key().to_bytes()),
    ))
}

pub fn keygen(private: impl AsRef<Path>, public: impl AsRef<Path>) -> Result<(), SigningError> {
    let (secret, verify) = generate_keypair()?;
    atomic_write(private.as_ref(), secret.as_bytes(), Some(0o600))?;
    atomic_write(public.as_ref(), verify.as_bytes(), None)
}

pub fn sign_package(
    dir: impl AsRef<Path>,
    private: impl AsRef<Path>,
    signer_key_id: impl Into<String>,
    output: impl AsRef<Path>,
) -> Result<PackageEnvelopeData, SigningError> {
    let dir = dir.as_ref();
    let output = output.as_ref();
    if output.starts_with(dir) {
        return Err(SigningError::Package(
            "envelope output must be outside package directory".into(),
        ));
    }
    let mut manifest = load_manifest(dir)?;
    manifest.canonical_workflow_hash = workflow_hash(dir)?;
    manifest.dependency_lock_hash = dependency_hash(dir)?;
    let payload = build_payload(dir)?;
    manifest.artifact_sha256 = hash(&payload);
    let key = read_signing(private.as_ref())?;
    let envelope = SignedPackageEnvelope::sign(manifest, payload, signer_key_id, &key)?;
    atomic_write(output, &serde_json::to_vec_pretty(&envelope)?, None)?;
    Ok(envelope)
}

pub fn verify_package(
    envelope: impl AsRef<Path>,
    dir: impl AsRef<Path>,
    public: impl AsRef<Path>,
) -> Result<PackageEnvelopeData, SigningError> {
    let envelope: PackageEnvelopeData = serde_json::from_slice(&fs::read(envelope)?)?;
    let key = read_verifying(public.as_ref())?;
    let mut keyring = TrustedKeyring::new();
    keyring.insert(envelope.signer_key_id.clone(), key);
    envelope.verify(&keyring)?;
    if workflow_hash(dir.as_ref())? != envelope.manifest.canonical_workflow_hash {
        return Err(SigningError::HashMismatch("canonical_workflow_hash".into()));
    }
    if dependency_hash(dir.as_ref())? != envelope.manifest.dependency_lock_hash {
        return Err(SigningError::HashMismatch("dependency_lock_hash".into()));
    }
    if build_payload(dir.as_ref())? != envelope.payload_bytes {
        return Err(SigningError::HashMismatch("payload_bytes".into()));
    }
    Ok(envelope)
}

pub fn permission_diff(
    old: impl AsRef<Path>,
    new: impl AsRef<Path>,
) -> Result<PermissionDiffData, SigningError> {
    let old: PackageEnvelopeData = serde_json::from_slice(&fs::read(old)?)?;
    let new: PackageEnvelopeData = serde_json::from_slice(&fs::read(new)?)?;
    Ok(PermissionEscalationDiff::between(
        &old.manifest,
        &new.manifest,
    )?)
}

pub fn build_index(
    paths: &[PathBuf],
    private: impl AsRef<Path>,
    signer_key_id: impl Into<String>,
    output: impl AsRef<Path>,
) -> Result<StaticIndex, SigningError> {
    let mut packages = Vec::with_capacity(paths.len());
    for path in paths {
        packages.push(serde_json::from_slice(&fs::read(path)?)?);
    }
    packages.sort_by(|a: &PackageEnvelopeData, b: &PackageEnvelopeData| {
        a.manifest
            .id
            .cmp(&b.manifest.id)
            .then(a.manifest.version.cmp(&b.manifest.version))
    });
    let key = read_signing(private.as_ref())?;
    let index = StaticIndex::sign(packages, signer_key_id, &key)?;
    atomic_write(output.as_ref(), &serde_json::to_vec_pretty(&index)?, None)?;
    Ok(index)
}

pub fn verify_index(
    index: impl AsRef<Path>,
    public: impl AsRef<Path>,
) -> Result<StaticIndex, SigningError> {
    let index: StaticIndex = serde_json::from_slice(&fs::read(index)?)?;
    let key = read_verifying(public.as_ref())?;
    let mut keyring = TrustedKeyring::new();
    keyring.insert(index.signer_key_id.clone(), key);
    index.verify(&keyring)?;
    Ok(index)
}

fn load_manifest(dir: &Path) -> Result<PackageManifest, SigningError> {
    let path = dir.join("manifest.json");
    if !path.is_file() {
        return Err(SigningError::Package("manifest.json is required".into()));
    }
    let mut value: Value = serde_json::from_slice(&fs::read(path)?)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| SigningError::Package("manifest.json must be an object".into()))?;
    let empty_hash = "0".repeat(64);
    for field in [
        "canonical_workflow_hash",
        "dependency_lock_hash",
        "artifact_sha256",
    ] {
        if object
            .get(field)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            object.insert(field.into(), Value::String(empty_hash.clone()));
        }
    }
    Ok(serde_json::from_value(value)?)
}

fn workflow_hash(dir: &Path) -> Result<String, SigningError> {
    let bytes = fs::read(dir.join("workflow.toml")).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            SigningError::Package("workflow.toml is required".into())
        } else {
            SigningError::Io(error)
        }
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| SigningError::Package("workflow.toml must be UTF-8".into()))?;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let canonical = normalized
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n");
    Ok(hash(
        if canonical.ends_with('\n') {
            canonical.into_bytes()
        } else {
            format!("{canonical}\n").into_bytes()
        }
        .as_slice(),
    ))
}

fn dependency_hash(dir: &Path) -> Result<String, SigningError> {
    for name in [
        "dependency-lock.json",
        "dependency.lock",
        "Cargo.lock",
        "package-lock.json",
    ] {
        let path = dir.join(name);
        if path.is_file() {
            let bytes = fs::read(path)?;
            if name.ends_with(".json") {
                let value: Value = serde_json::from_slice(&bytes)?;
                return Ok(hash(&canonical(&value)?));
            }
            return Ok(hash(&bytes));
        }
    }
    Err(SigningError::Package(
        "dependency lock file is required".into(),
    ))
}

fn build_payload(dir: &Path) -> Result<Vec<u8>, SigningError> {
    let mut files = Vec::new();
    collect_files(dir, dir, &mut files)?;
    files.retain(|(path, _)| path != Path::new("manifest.json"));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut payload = b"sparkflow.package.payload.v1\0".to_vec();
    for (path, bytes) in files {
        let path = path.to_string_lossy().replace('\\', "/");
        payload.extend_from_slice(&(path.len() as u64).to_be_bytes());
        payload.extend_from_slice(path.as_bytes());
        payload.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        payload.extend_from_slice(&bytes);
    }
    Ok(payload)
}
fn collect_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), SigningError> {
    for entry in fs::read_dir(current)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        let relative = path
            .strip_prefix(root)
            .map_err(|error| SigningError::Package(error.to_string()))?
            .to_path_buf();
        if metadata.file_type().is_symlink() {
            return Err(SigningError::Package(format!(
                "symlink is not allowed: {}",
                relative.display()
            )));
        }
        if metadata.is_dir() {
            collect_files(root, &path, out)?;
        } else if metadata.is_file() {
            out.push((relative, fs::read(path)?));
        }
    }
    Ok(())
}
fn canonical(value: &Value) -> Result<Vec<u8>, SigningError> {
    fn sort(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                let mut sorted = Map::new();
                for (key, child) in entries {
                    sorted.insert(key.clone(), sort(child));
                }
                Value::Object(sorted)
            }
            Value::Array(items) => Value::Array(items.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    Ok(serde_json::to_vec(&sort(value))?)
}
fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn read_key(path: &Path) -> Result<Vec<u8>, SigningError> {
    let bytes = fs::read(path)?;
    let text = String::from_utf8_lossy(&bytes).trim().to_owned();
    if text.len() == 64 {
        Ok(hex::decode(text).map_err(|error| SigningError::Hex(error.to_string()))?)
    } else {
        Ok(bytes)
    }
}
fn read_signing(path: &Path) -> Result<SigningKey, SigningError> {
    Ok(SigningKey::from_bytes(
        &read_key(path)?
            .try_into()
            .map_err(|_| SigningError::Key("private key must be 32 bytes".into()))?,
    ))
}
fn read_verifying(path: &Path) -> Result<VerifyingKey, SigningError> {
    VerifyingKey::from_bytes(
        &read_key(path)?
            .try_into()
            .map_err(|_| SigningError::Key("public key must be 32 bytes".into()))?,
    )
    .map_err(|error| SigningError::Key(error.to_string()))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
#[cfg_attr(not(unix), allow(unused_variables))]
fn atomic_write(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), SigningError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|x| x.to_str()).unwrap_or("out"),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options
            .create_new(true)
            .write(true)
            .mode(mode.unwrap_or(0o644));
        options.open(&temp)?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)?;
    Ok(())
}

pub fn sign(
    dir: impl AsRef<Path>,
    private: impl AsRef<Path>,
    signer_key_id: impl Into<String>,
    output: impl AsRef<Path>,
) -> Result<PackageEnvelopeData, SigningError> {
    sign_package(dir, private, signer_key_id, output)
}
pub fn verify(
    envelope: impl AsRef<Path>,
    dir: impl AsRef<Path>,
    public: impl AsRef<Path>,
) -> Result<PackageEnvelopeData, SigningError> {
    verify_package(envelope, dir, public)
}
pub fn diff(
    old: impl AsRef<Path>,
    new: impl AsRef<Path>,
) -> Result<PermissionDiffData, SigningError> {
    permission_diff(old, new)
}

fn option_value(args: &[String], names: &[&str]) -> Option<String> {
    for (index, arg) in args.iter().enumerate() {
        for name in names {
            let flag = format!("--{name}");
            if arg == &flag {
                return args.get(index + 1).cloned();
            }
            if let Some(value) = arg.strip_prefix(&(flag + "=")) {
                return Some(value.to_owned());
            }
        }
    }
    None
}
fn positional(args: &[String]) -> Vec<String> {
    let mut values = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') {
                skip = true;
            }
        } else {
            values.push(arg.clone());
        }
    }
    values
}
fn required_arg(
    args: &[String],
    names: &[&str],
    index: usize,
    usage: &str,
) -> Result<String, SigningError> {
    option_value(args, names)
        .or_else(|| positional(args).get(index).cloned())
        .ok_or_else(|| SigningError::Usage(usage.into()))
}

pub fn run_cli<I: IntoIterator<Item = String>>(arguments: I) -> Result<(), SigningError> {
    let mut args = arguments.into_iter();
    let command = args.next().ok_or_else(|| {
        SigningError::Usage("package-signer <keygen|sign|verify|diff|build-index>".into())
    })?;
    let rest: Vec<String> = args.collect();
    match command.as_str() {
        "keygen" => keygen(
            required_arg(
                &rest,
                &["private-key", "private"],
                0,
                "keygen PRIVATE PUBLIC",
            )?,
            required_arg(&rest, &["public-key", "public"], 1, "keygen PRIVATE PUBLIC")?,
        ),
        "sign" => sign_package(
            required_arg(
                &rest,
                &["package-dir", "package"],
                0,
                "sign PACKAGE PRIVATE KEY_ID OUTPUT",
            )?,
            required_arg(&rest, &["private-key", "private"], 1, "missing private key")?,
            required_arg(&rest, &["signer-key-id", "signer"], 2, "missing key id")?,
            required_arg(&rest, &["output", "envelope"], 3, "missing output")?,
        )
        .map(|_| ()),
        "verify" => verify_package(
            required_arg(&rest, &["envelope"], 0, "verify ENVELOPE PACKAGE PUBLIC")?,
            required_arg(&rest, &["package-dir", "package"], 1, "missing package")?,
            required_arg(&rest, &["public-key", "public"], 2, "missing public key")?,
        )
        .map(|_| ()),
        "diff" => {
            let result = permission_diff(
                required_arg(&rest, &["old", "old-envelope"], 0, "diff OLD NEW")?,
                required_arg(&rest, &["new", "new-envelope"], 1, "missing new envelope")?,
            )?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        "build-index" => {
            let values = positional(&rest);
            let output_flag = option_value(&rest, &["output", "index"]).is_some();
            let private_flag = option_value(&rest, &["private-key", "private"]).is_some();
            let signer_flag = option_value(&rest, &["signer-key-id", "signer"]).is_some();
            let output = required_arg(&rest, &["output", "index"], 0, "missing output")?;
            let private =
                required_arg(&rest, &["private-key", "private"], 1, "missing private key")?;
            let signer = required_arg(&rest, &["signer-key-id", "signer"], 2, "missing key id")?;
            let required =
                usize::from(!output_flag) + usize::from(!private_flag) + usize::from(!signer_flag);
            let packages = values
                .get(required..)
                .unwrap_or_default()
                .iter()
                .map(PathBuf::from)
                .collect::<Vec<_>>();
            build_index(&packages, private, signer, output).map(|_| ())
        }
        _ => Err(SigningError::Usage(
            "package-signer <keygen|sign|verify|diff|build-index>".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_core_store::ExtensionStore;
    use tempfile::tempdir;
    #[test]
    fn signer_round_trip_requires_workflow_toml_and_core_verify() {
        let directory = tempdir().unwrap();
        let package = directory.path().join("package");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("manifest.json"), r#"{"id":"demo","name":"Demo","version":"1.0.0","publisher_id":"pub","canonical_workflow_hash":"","dependency_lock_hash":"","artifact_sha256":"","capabilities":[],"entitlement_product":null,"min_core_version":"0.1.0"}"#).unwrap();
        fs::write(
            package.join("workflow.toml"),
            b"[workflow]\nname = \"demo\"\n",
        )
        .unwrap();
        fs::write(package.join("dependency.lock"), b"dep = 1\n").unwrap();
        let private = directory.path().join("private");
        let public = directory.path().join("public");
        keygen(&private, &public).unwrap();
        let envelope_path = directory.path().join("envelope.json");
        let envelope = sign_package(&package, &private, "publisher", &envelope_path).unwrap();
        verify_package(&envelope_path, &package, &public).unwrap();
        let key = read_verifying(&public).unwrap();
        let mut keyring = TrustedKeyring::new();
        keyring.insert("publisher", key);
        envelope.verify(&keyring).unwrap();
        let mut store = ExtensionStore::new(directory.path().join("store")).unwrap();
        store.install(&envelope, &keyring).unwrap();
        let index_path = directory.path().join("index.json");
        build_index(
            std::slice::from_ref(&envelope_path),
            &private,
            "publisher",
            &index_path,
        )
        .unwrap();
        verify_index(&index_path, &public).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&private).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(
            sign_package(
                directory.path().join("missing"),
                &private,
                "publisher",
                directory.path().join("missing.json")
            )
            .is_err()
        );
    }
}
