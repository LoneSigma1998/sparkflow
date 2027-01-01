//! Ed25519 package signing helpers.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;
pub const TOOL_NAME: &str = "sparkflow-package-signer";
pub const CORE_STORE_CRATE: &str = sparkflow_core_store::CRATE_NAME;
#[derive(Debug, Error)]
pub enum SigningError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityClaimData {
    pub name: String,
    #[serde(default)]
    pub resources: Vec<String>,
    pub effect: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifestData {
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher_id: String,
    pub canonical_workflow_hash: String,
    pub dependency_lock_hash: String,
    pub artifact_sha256: String,
    #[serde(default)]
    pub capabilities: Vec<CapabilityClaimData>,
    #[serde(default)]
    pub entitlement_product: Option<String>,
    pub min_core_version: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageEnvelopeData {
    pub manifest: PackageManifestData,
    pub signer_key_id: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_bytes: Option<Vec<u8>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDiffData {
    pub escalated: bool,
    pub added_capabilities: Vec<String>,
    pub added_resources: Vec<String>,
    pub elevated_effects: Vec<String>,
    pub v2_canonical_workflow_hash: Option<String>,
    pub v2_dependency_lock_hash: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticIndex {
    pub packages: Vec<PackageEnvelopeData>,
    pub signer_key_id: String,
    pub signature_hex: String,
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
    atomic_write(private.as_ref(), format!("{secret}\n").as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(private, fs::Permissions::from_mode(0o600))?;
    }
    atomic_write(public.as_ref(), format!("{verify}\n").as_bytes())
}
pub fn sign_package(
    dir: impl AsRef<Path>,
    private: impl AsRef<Path>,
    signer_key_id: impl Into<String>,
    output: impl AsRef<Path>,
) -> Result<PackageEnvelopeData, SigningError> {
    let dir = dir.as_ref();
    let mut manifest = load_manifest(dir)?;
    manifest.canonical_workflow_hash =
        named_hash(dir, &["workflow.json", "workflow.yaml", "workflow.yml"])?;
    manifest.dependency_lock_hash = named_hash(
        dir,
        &[
            "dependency-lock.json",
            "dependency.lock",
            "Cargo.lock",
            "package-lock.json",
        ],
    )?;
    manifest.artifact_sha256 = artifact_hash(dir)?;
    validate_manifest(&manifest)?;
    let key = read_signing(private.as_ref())?;
    let sig = key.sign(&canonical(&serde_json::to_value(&manifest)?)?);
    let envelope = PackageEnvelopeData {
        manifest,
        signer_key_id: signer_key_id.into(),
        signature_hex: hex::encode(sig.to_bytes()),
        payload_bytes: None,
    };
    atomic_write(output.as_ref(), &serde_json::to_vec_pretty(&envelope)?)?;
    Ok(envelope)
}
pub fn verify_package(
    envelope: impl AsRef<Path>,
    dir: impl AsRef<Path>,
    public: impl AsRef<Path>,
) -> Result<PackageEnvelopeData, SigningError> {
    let envelope: PackageEnvelopeData = serde_json::from_slice(&fs::read(envelope)?)?;
    validate_manifest(&envelope.manifest)?;
    let key = read_verifying(public.as_ref())?;
    let sig = Signature::from_slice(
        &hex::decode(&envelope.signature_hex).map_err(|e| SigningError::Hex(e.to_string()))?,
    )
    .map_err(|e| SigningError::Key(e.to_string()))?;
    key.verify_strict(
        &canonical(&serde_json::to_value(&envelope.manifest)?)?,
        &sig,
    )
    .map_err(|_| SigningError::Verification)?;
    let dir = dir.as_ref();
    if named_hash(dir, &["workflow.json", "workflow.yaml", "workflow.yml"])?
        != envelope.manifest.canonical_workflow_hash
    {
        return Err(SigningError::HashMismatch("canonical_workflow_hash".into()));
    }
    if named_hash(
        dir,
        &[
            "dependency-lock.json",
            "dependency.lock",
            "Cargo.lock",
            "package-lock.json",
        ],
    )? != envelope.manifest.dependency_lock_hash
    {
        return Err(SigningError::HashMismatch("dependency_lock_hash".into()));
    }
    if artifact_hash(dir)? != envelope.manifest.artifact_sha256 {
        return Err(SigningError::HashMismatch("artifact_sha256".into()));
    }
    Ok(envelope)
}
pub fn permission_diff(
    old: impl AsRef<Path>,
    new: impl AsRef<Path>,
) -> Result<PermissionDiffData, SigningError> {
    let old: PackageEnvelopeData = serde_json::from_slice(&fs::read(old)?)?;
    let new: PackageEnvelopeData = serde_json::from_slice(&fs::read(new)?)?;
    Ok(diff_manifests(&old.manifest, &new.manifest))
}
pub fn build_index(
    paths: &[PathBuf],
    private: impl AsRef<Path>,
    signer_key_id: impl Into<String>,
    output: impl AsRef<Path>,
) -> Result<StaticIndex, SigningError> {
    let mut packages: Vec<PackageEnvelopeData> = Vec::with_capacity(paths.len());
    for path in paths {
        packages.push(serde_json::from_slice(&fs::read(path)?)?);
    }
    packages.sort_by(|a, b| {
        a.manifest
            .id
            .cmp(&b.manifest.id)
            .then(a.manifest.version.cmp(&b.manifest.version))
    });
    let key = read_signing(private.as_ref())?;
    let signer_key_id = signer_key_id.into();
    let unsigned = serde_json::json!({"packages":packages,"signer_key_id":signer_key_id});
    let sig = key.sign(&canonical(&unsigned)?);
    let index = StaticIndex {
        packages: serde_json::from_value(unsigned["packages"].clone())?,
        signer_key_id,
        signature_hex: hex::encode(sig.to_bytes()),
    };
    atomic_write(output.as_ref(), &serde_json::to_vec_pretty(&index)?)?;
    Ok(index)
}
fn diff_manifests(old: &PackageManifestData, new: &PackageManifestData) -> PermissionDiffData {
    let mut ac = Vec::new();
    let mut ar = Vec::new();
    let mut ee = Vec::new();
    for c in &new.capabilities {
        match old.capabilities.iter().find(|x| x.name == c.name) {
            None => {
                ac.push(c.name.clone());
                for r in &c.resources {
                    ar.push(r.clone());
                }
                ee.push(format!("{}:{}", c.name, c.effect));
            }
            Some(p) => {
                for r in &c.resources {
                    if !p.resources.contains(r) {
                        ar.push(r.clone());
                    }
                }
                if rank(&c.effect) > rank(&p.effect) {
                    ee.push(format!("{}:{}->{}", c.name, p.effect, c.effect));
                }
            }
        }
    }
    ac.sort();
    ar.sort();
    ee.sort();
    PermissionDiffData {
        escalated: !ac.is_empty() || !ar.is_empty() || !ee.is_empty(),
        added_capabilities: ac,
        added_resources: ar,
        elevated_effects: ee,
        v2_canonical_workflow_hash: Some(new.canonical_workflow_hash.clone()),
        v2_dependency_lock_hash: Some(new.dependency_lock_hash.clone()),
    }
}
fn rank(v: &str) -> u8 {
    match v.to_ascii_lowercase().as_str() {
        "pure" => 0,
        "reversible" => 1,
        "compensable" => 2,
        "irreversible" => 3,
        _ => 255,
    }
}
fn load_manifest(dir: &Path) -> Result<PackageManifestData, SigningError> {
    let path = dir.join("manifest.json");
    if path.is_file() {
        return Ok(serde_json::from_slice(&fs::read(path)?)?);
    }
    let id = dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| SigningError::Package("package directory has no name".into()))?
        .to_owned();
    Ok(PackageManifestData {
        id: id.clone(),
        name: id,
        version: "0.1.0".into(),
        publisher_id: "local".into(),
        canonical_workflow_hash: String::new(),
        dependency_lock_hash: String::new(),
        artifact_sha256: String::new(),
        capabilities: Vec::new(),
        entitlement_product: None,
        min_core_version: "0.1.0".into(),
    })
}
fn validate_manifest(m: &PackageManifestData) -> Result<(), SigningError> {
    for (label, v) in [
        ("id", &m.id),
        ("name", &m.name),
        ("publisher_id", &m.publisher_id),
        ("min_core_version", &m.min_core_version),
    ] {
        if v.trim().is_empty() {
            return Err(SigningError::Package(format!("{label} is empty")));
        }
    }
    if !semver(&m.version) || !semver(&m.min_core_version) {
        return Err(SigningError::Package(
            "version must be strict SemVer".into(),
        ));
    }
    for claim in &m.capabilities {
        if claim.name.trim().is_empty()
            || !matches!(
                claim.effect.to_ascii_lowercase().as_str(),
                "pure" | "reversible" | "compensable" | "irreversible"
            )
        {
            return Err(SigningError::Package("invalid capability claim".into()));
        }
        if claim.resources.is_empty()
            || claim.resources.iter().any(|resource| {
                resource.is_empty()
                    || resource == "*"
                    || resource.contains(['*', '?', '['])
                    || resource.contains("..")
                    || resource.contains('\0')
                    || (resource.len() >= 2
                        && resource.as_bytes()[1] == b':'
                        && resource.as_bytes()[0].is_ascii_alphabetic())
            })
        {
            return Err(SigningError::Package(
                "invalid capability resource scope".into(),
            ));
        }
    }
    Ok(())
}
fn semver(v: &str) -> bool {
    let (without_build, build) = v
        .split_once('+')
        .map_or((v, None), |(core, build)| (core, Some(build)));
    if let Some(build) = build
        && (build.is_empty()
            || build.split('.').any(|part| {
                part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return false;
    }
    let (core, pre) = without_build
        .split_once('-')
        .map_or((without_build, None), |(core, pre)| (core, Some(pre)));
    if let Some(pre) = pre
        && (pre.is_empty()
            || pre.split('.').any(|part| {
                part.is_empty()
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || (part.len() > 1
                        && part.starts_with('0')
                        && part.bytes().all(|b| b.is_ascii_digit()))
            }))
    {
        return false;
    }
    let parts: Vec<_> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part == &"0" || !part.starts_with('0'))
        })
}
fn named_hash(dir: &Path, names: &[&str]) -> Result<String, SigningError> {
    for name in names {
        let path = dir.join(name);
        if path.is_file() {
            let b = fs::read(path)?;
            if name.ends_with(".json") {
                let v: Value = serde_json::from_slice(&b)?;
                return Ok(hash(&canonical(&v)?));
            }
            return Ok(hash(&b));
        }
    }
    Ok(hash(&[]))
}
fn artifact_hash(dir: &Path) -> Result<String, SigningError> {
    let mut f = Vec::new();
    collect_files(dir, dir, &mut f)?;
    f.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    h.update(b"sparkflow.package.artifact.v1\0");
    for (p, b) in f {
        if p == Path::new("manifest.json") {
            continue;
        }
        h.update(p.to_string_lossy().replace('\\', "/").as_bytes());
        h.update([0]);
        h.update((b.len() as u64).to_be_bytes());
        h.update(b)
    }
    Ok(hex::encode(h.finalize()))
}
fn collect_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) -> Result<(), SigningError> {
    for e in fs::read_dir(cur)? {
        let p = e?.path();
        let rel = p
            .strip_prefix(root)
            .map_err(|x| SigningError::Package(x.to_string()))?
            .to_path_buf();
        let m = fs::symlink_metadata(&p)?;
        if m.file_type().is_symlink() {
            return Err(SigningError::Package(format!(
                "symlink is not allowed: {}",
                rel.display()
            )));
        }
        if m.is_dir() {
            collect_files(root, &p, out)?
        } else if m.is_file() {
            out.push((rel, fs::read(p)?))
        }
    }
    Ok(())
}
fn canonical(v: &Value) -> Result<Vec<u8>, SigningError> {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut e: Vec<_> = m.iter().collect();
                e.sort_by(|a, b| a.0.cmp(b.0));
                let mut o = Map::new();
                for (k, c) in e {
                    o.insert(k.clone(), sort(c));
                }
                Value::Object(o)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            _ => v.clone(),
        }
    }
    Ok(serde_json::to_vec(&sort(v))?)
}
fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
fn read_key(p: &Path) -> Result<Vec<u8>, SigningError> {
    let b = fs::read(p)?;
    let t = String::from_utf8_lossy(&b).trim().to_owned();
    if t.len() == 64 {
        hex::decode(t).map_err(|e| SigningError::Hex(e.to_string()))
    } else {
        Ok(b)
    }
}
fn read_signing(p: &Path) -> Result<SigningKey, SigningError> {
    let b: [u8; 32] = read_key(p)?
        .try_into()
        .map_err(|_| SigningError::Key("private key must be 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&b))
}
fn read_verifying(p: &Path) -> Result<VerifyingKey, SigningError> {
    let b: [u8; 32] = read_key(p)?
        .try_into()
        .map_err(|_| SigningError::Key("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&b).map_err(|e| SigningError::Key(e.to_string()))
}
fn atomic_write(p: &Path, b: &[u8]) -> Result<(), SigningError> {
    let parent = p.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.tmp-{}",
        p.file_name().and_then(|x| x.to_str()).unwrap_or("out"),
        std::process::id()
    ));
    fs::write(&temp, b)?;
    fs::rename(temp, p)?;
    Ok(())
}
/// Alias retained for callers that model the CLI verbs directly.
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
            let diff = permission_diff(
                required_arg(&rest, &["old", "old-envelope"], 0, "diff OLD NEW")?,
                required_arg(&rest, &["new", "new-envelope"], 1, "missing new envelope")?,
            )?;
            println!("{}", serde_json::to_string_pretty(&diff)?);
            Ok(())
        }
        "build-index" => {
            let values = positional(&rest);
            let output_from_flag = option_value(&rest, &["output", "index"]).is_some();
            let private_from_flag = option_value(&rest, &["private-key", "private"]).is_some();
            let signer_from_flag = option_value(&rest, &["signer-key-id", "signer"]).is_some();
            let output = required_arg(&rest, &["output", "index"], 0, "missing output")?;
            let private =
                required_arg(&rest, &["private-key", "private"], 1, "missing private key")?;
            let signer = required_arg(&rest, &["signer-key-id", "signer"], 2, "missing key id")?;
            let positional_required = usize::from(!output_from_flag)
                + usize::from(!private_from_flag)
                + usize::from(!signer_from_flag);
            let packages: Vec<PathBuf> = values
                .get(positional_required..)
                .unwrap_or_default()
                .iter()
                .map(PathBuf::from)
                .collect();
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
    use tempfile::tempdir;
    #[test]
    fn sign_verify_and_tamper() {
        let t = tempdir().unwrap();
        let p = t.path().join("pkg");
        fs::create_dir(&p).unwrap();
        fs::write(p.join("manifest.json"), r#"{"id":"demo","name":"Demo","version":"1.2.3","publisher_id":"pub","canonical_workflow_hash":"","dependency_lock_hash":"","artifact_sha256":"","capabilities":[],"entitlement_product":null,"min_core_version":"0.1.0"}"#).unwrap();
        fs::write(p.join("workflow.json"), b"{}").unwrap();
        let sk = t.path().join("sk");
        let pk = t.path().join("pk");
        keygen(&sk, &pk).unwrap();
        let e = t.path().join("e");
        sign_package(&p, &sk, "k", &e).unwrap();
        verify_package(&e, &p, &pk).unwrap();
        fs::write(p.join("x"), b"tamper").unwrap();
        assert!(matches!(
            verify_package(&e, &p, &pk),
            Err(SigningError::HashMismatch(_))
        ));
    }
}
