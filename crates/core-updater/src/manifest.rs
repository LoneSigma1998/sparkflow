//! Signed release metadata and fail-closed update policy checks.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, Ipv6Addr},
    str::FromStr,
};
use thiserror::Error;

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_ARTIFACT_SIZE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseChannel {
    Stable,
    Beta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    MacOsArm64,
    MacOsX64,
    WindowsX64,
    WindowsArm64,
    LinuxX64,
    LinuxArm64,
}

impl TargetPlatform {
    /// Returns the platform supported by the current build, if it is in the release protocol.
    pub fn current() -> Option<Self> {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            return Some(Self::MacOsArm64);
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            return Some(Self::MacOsX64);
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            return Some(Self::WindowsX64);
        }
        #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
        {
            return Some(Self::WindowsArm64);
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            return Some(Self::LinuxX64);
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            return Some(Self::LinuxArm64);
        }
        #[allow(unreachable_code)]
        None
    }
}

#[derive(Debug, Clone)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Vec<PreReleaseIdentifier>,
    pub build_metadata: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseIdentifier {
    Numeric(u64),
    AlphaNumeric(String),
}

impl SemVer {
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre_release: Vec::new(),
            build_metadata: None,
        }
    }

    pub fn parse(value: &str) -> Result<Self, ManifestError> {
        value.parse()
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre_release.is_empty()
    }
}

impl Default for SemVer {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre_release.is_empty() {
            formatter.write_str("-")?;
            for (index, identifier) in self.pre_release.iter().enumerate() {
                if index > 0 {
                    formatter.write_str(".")?;
                }
                match identifier {
                    PreReleaseIdentifier::Numeric(value) => write!(formatter, "{value}")?,
                    PreReleaseIdentifier::AlphaNumeric(value) => formatter.write_str(value)?,
                }
            }
        }
        if let Some(build) = &self.build_metadata {
            write!(formatter, "+{build}")?;
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = ManifestError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_semver(value)
    }
}

impl Serialize for SemVer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| compare_prerelease(&self.pre_release, &other.pre_release))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SemVer {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifact {
    pub platform: TargetPlatform,
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

impl ReleaseArtifact {
    pub fn validate(&self) -> Result<(), ManifestError> {
        validate_download_url(&self.url)?;
        if self.size_bytes > MAX_ARTIFACT_SIZE_BYTES {
            return Err(ManifestError::ArtifactTooLarge {
                size: self.size_bytes,
                maximum: MAX_ARTIFACT_SIZE_BYTES,
            });
        }
        let digest = hex::decode(&self.sha256).map_err(|_| ManifestError::InvalidSha256)?;
        if digest.len() != 32 {
            return Err(ManifestError::InvalidSha256);
        }
        Ok(())
    }

    pub fn sha256_matches(&self, bytes: &[u8]) -> bool {
        let digest = Sha256::digest(bytes);
        hex::encode(digest).eq_ignore_ascii_case(&self.sha256)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: SemVer,
    pub channel: ReleaseChannel,
    pub published_at_unix_ms: i64,
    pub min_supported_version: SemVer,
    pub release_notes: String,
    pub artifacts: Vec<ReleaseArtifact>,
}

impl ReleaseManifest {
    pub fn canonical_json(&self) -> Result<Vec<u8>, ManifestError> {
        serde_json::to_vec(self).map_err(ManifestError::Serialization)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        self.canonical_json()
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedSchema(self.schema_version));
        }
        if self.artifacts.is_empty() {
            return Err(ManifestError::NoArtifacts);
        }
        for artifact in &self.artifacts {
            artifact.validate()?;
        }
        Ok(())
    }

    pub fn artifact_for(
        &self,
        platform: TargetPlatform,
    ) -> Result<&ReleaseArtifact, ManifestError> {
        self.artifacts
            .iter()
            .find(|artifact| artifact.platform == platform)
            .ok_or(ManifestError::NoArtifactForPlatform(platform))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseManifest {
    pub manifest: ReleaseManifest,
    pub key_id: String,
    pub signature_hex: String,
}

impl SignedReleaseManifest {
    pub fn sign(manifest: ReleaseManifest, key_id: impl Into<String>, key: &SigningKey) -> Self {
        let payload = serde_json::to_vec(&manifest).unwrap_or_default();
        let signature = key.sign(&payload);
        Self {
            manifest,
            key_id: key_id.into(),
            signature_hex: hex::encode(signature.to_bytes()),
        }
    }

    pub fn verify_signature(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        revoked_key_ids: &HashSet<String>,
    ) -> Result<(), ManifestError> {
        self.verify_with_trust_store(&TrustStore {
            trusted_keys: trusted_keys.clone(),
            revoked_key_ids: revoked_key_ids.clone(),
            revoked_public_keys: Vec::new(),
        })
    }

    pub fn verify_with_trust_store(&self, trust: &TrustStore) -> Result<(), ManifestError> {
        self.manifest.validate()?;
        if self.key_id.is_empty() {
            return Err(ManifestError::MissingKeyId);
        }
        if trust.revoked_key_ids.contains(&self.key_id) {
            return Err(ManifestError::RevokedKey(self.key_id.clone()));
        }
        let key = trust
            .trusted_keys
            .get(&self.key_id)
            .ok_or_else(|| ManifestError::UnknownKey(self.key_id.clone()))?;
        if trust
            .revoked_public_keys
            .iter()
            .any(|candidate| candidate == key)
        {
            return Err(ManifestError::RevokedKey(self.key_id.clone()));
        }
        let signature_bytes = hex::decode(&self.signature_hex)
            .map_err(|_| ManifestError::InvalidSignatureEncoding)?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| ManifestError::InvalidSignatureEncoding)?;
        let payload = self.manifest.canonical_json()?;
        key.verify_strict(&payload, &signature)
            .map_err(|_| ManifestError::SignatureVerificationFailed)
    }

    pub fn validate_for(
        &self,
        current_version: &SemVer,
        channel: ReleaseChannel,
        platform: TargetPlatform,
        trust: &TrustStore,
    ) -> Result<ReleaseArtifact, ManifestError> {
        self.verify_with_trust_store(trust)?;
        if self.manifest.version <= *current_version {
            return Err(ManifestError::Downgrade {
                current: Box::new(current_version.clone()),
                candidate: Box::new(self.manifest.version.clone()),
            });
        }
        if channel == ReleaseChannel::Stable && self.manifest.channel != ReleaseChannel::Stable {
            return Err(ManifestError::ChannelMismatch {
                client: channel,
                candidate: self.manifest.channel,
            });
        }
        if self.manifest.channel == ReleaseChannel::Stable && self.manifest.version.is_prerelease()
        {
            return Err(ManifestError::StablePrerelease);
        }
        if *current_version < self.manifest.min_supported_version {
            return Err(ManifestError::UnsupportedCurrentVersion {
                current: Box::new(current_version.clone()),
                minimum: Box::new(self.manifest.min_supported_version.clone()),
            });
        }
        self.manifest.artifact_for(platform).cloned()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    pub trusted_keys: HashMap<String, VerifyingKey>,
    pub revoked_key_ids: HashSet<String>,
    pub revoked_public_keys: Vec<VerifyingKey>,
}

impl TrustStore {
    pub fn new(trusted_keys: HashMap<String, VerifyingKey>) -> Self {
        Self {
            trusted_keys,
            ..Self::default()
        }
    }

    pub fn with_revoked_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.revoked_key_ids.insert(key_id.into());
        self
    }

    pub fn with_revoked_public_key(mut self, key: VerifyingKey) -> Self {
        self.revoked_public_keys.push(key);
        self
    }
}

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("unsupported manifest schema version {0}")]
    UnsupportedSchema(u32),
    #[error("manifest has no artifacts")]
    NoArtifacts,
    #[error("no artifact for platform {0:?}")]
    NoArtifactForPlatform(TargetPlatform),
    #[error("artifact is too large: {size} bytes, maximum is {maximum}")]
    ArtifactTooLarge { size: u64, maximum: u64 },
    #[error("artifact SHA-256 must be exactly 32 bytes of hexadecimal")]
    InvalidSha256,
    #[error("release manifest key id is missing")]
    MissingKeyId,
    #[error("release signing key {0} is not trusted")]
    UnknownKey(String),
    #[error("release signing key {0} is revoked")]
    RevokedKey(String),
    #[error("signature is not valid hexadecimal Ed25519 data")]
    InvalidSignatureEncoding,
    #[error("release manifest signature verification failed")]
    SignatureVerificationFailed,
    #[error("candidate version {candidate} is not newer than current version {current}")]
    Downgrade {
        current: Box<SemVer>,
        candidate: Box<SemVer>,
    },
    #[error("release channel mismatch: client {client:?}, candidate {candidate:?}")]
    ChannelMismatch {
        client: ReleaseChannel,
        candidate: ReleaseChannel,
    },
    #[error("stable releases must not use a pre-release version")]
    StablePrerelease,
    #[error("current version {current} is below the release minimum {minimum}")]
    UnsupportedCurrentVersion {
        current: Box<SemVer>,
        minimum: Box<SemVer>,
    },
    #[error("download URL is not allowed: {0}")]
    InvalidDownloadUrl(String),
    #[error("invalid semantic version: {0}")]
    InvalidSemVer(String),
}

fn parse_semver(value: &str) -> Result<SemVer, ManifestError> {
    if value.is_empty() || value.trim() != value {
        return Err(ManifestError::InvalidSemVer(value.to_owned()));
    }
    let (without_build, build_metadata) = match value.split_once('+') {
        Some((base, build)) if !build.is_empty() => (base, Some(build.to_owned())),
        Some(_) => return Err(ManifestError::InvalidSemVer(value.to_owned())),
        None => (value, None),
    };
    if let Some(build) = &build_metadata {
        validate_identifiers(build).map_err(|_| ManifestError::InvalidSemVer(value.to_owned()))?;
    }
    let (core, pre_text) = match without_build.split_once('-') {
        Some((core, pre)) if !pre.is_empty() => (core, Some(pre)),
        Some(_) => return Err(ManifestError::InvalidSemVer(value.to_owned())),
        None => (without_build, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(ManifestError::InvalidSemVer(value.to_owned()));
    }
    let numbers = parts
        .iter()
        .map(|part| parse_numeric_identifier(part))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ManifestError::InvalidSemVer(value.to_owned()))?;
    let mut pre_release = Vec::new();
    if let Some(pre) = pre_text {
        for identifier in pre.split('.') {
            if identifier.is_empty() || !identifier.bytes().all(is_identifier_char) {
                return Err(ManifestError::InvalidSemVer(value.to_owned()));
            }
            if identifier.bytes().all(|byte| byte.is_ascii_digit()) {
                if identifier.len() > 1 && identifier.starts_with('0') {
                    return Err(ManifestError::InvalidSemVer(value.to_owned()));
                }
                let number = identifier
                    .parse::<u64>()
                    .map_err(|_| ManifestError::InvalidSemVer(value.to_owned()))?;
                pre_release.push(PreReleaseIdentifier::Numeric(number));
            } else {
                pre_release.push(PreReleaseIdentifier::AlphaNumeric(identifier.to_owned()));
            }
        }
    }
    Ok(SemVer {
        major: numbers[0],
        minor: numbers[1],
        patch: numbers[2],
        pre_release,
        build_metadata,
    })
}

fn parse_numeric_identifier(value: &str) -> Result<u64, ()> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(());
    }
    value.parse().map_err(|_| ())
}

fn validate_identifiers(value: &str) -> Result<(), ()> {
    for identifier in value.split('.') {
        if identifier.is_empty() || !identifier.bytes().all(is_identifier_char) {
            return Err(());
        }
    }
    Ok(())
}

fn is_identifier_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

fn compare_prerelease(left: &[PreReleaseIdentifier], right: &[PreReleaseIdentifier]) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (left_item, right_item) in left.iter().zip(right) {
                let ordering = match (left_item, right_item) {
                    (PreReleaseIdentifier::Numeric(a), PreReleaseIdentifier::Numeric(b)) => {
                        a.cmp(b)
                    }
                    (PreReleaseIdentifier::Numeric(_), PreReleaseIdentifier::AlphaNumeric(_)) => {
                        Ordering::Less
                    }
                    (PreReleaseIdentifier::AlphaNumeric(_), PreReleaseIdentifier::Numeric(_)) => {
                        Ordering::Greater
                    }
                    (
                        PreReleaseIdentifier::AlphaNumeric(a),
                        PreReleaseIdentifier::AlphaNumeric(b),
                    ) => a.cmp(b),
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            left.len().cmp(&right.len())
        }
    }
}

fn validate_download_url(url: &str) -> Result<(), ManifestError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| ManifestError::InvalidDownloadUrl("HTTPS is required".to_owned()))?;
    if rest.is_empty() || rest.starts_with('/') || rest.contains([' ', '\n', '\r', '\t']) {
        return Err(ManifestError::InvalidDownloadUrl(
            "malformed authority".to_owned(),
        ));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(ManifestError::InvalidDownloadUrl(
            "userinfo is forbidden".to_owned(),
        ));
    }
    let host = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| ManifestError::InvalidDownloadUrl("invalid IPv6 host".to_owned()))?;
        if end + 1 < authority.len() {
            let port = authority[end + 1..]
                .strip_prefix(':')
                .ok_or_else(|| ManifestError::InvalidDownloadUrl("invalid port".to_owned()))?;
            if port.parse::<u16>().is_err() {
                return Err(ManifestError::InvalidDownloadUrl("invalid port".to_owned()));
            }
        }
        &authority[1..end]
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                if port.parse::<u16>().is_err() {
                    ""
                } else {
                    host
                }
            })
    };
    if host.is_empty() || host.contains(':') && !authority.starts_with('[') {
        return Err(ManifestError::InvalidDownloadUrl("invalid host".to_owned()));
    }
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(ManifestError::InvalidDownloadUrl("empty host".to_owned()));
    }
    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".internal")
    {
        return Err(ManifestError::InvalidDownloadUrl(
            "local hostname is forbidden".to_owned(),
        ));
    }
    match normalized.parse::<IpAddr>() {
        Ok(address) if is_forbidden_ip(address) => {
            return Err(ManifestError::InvalidDownloadUrl(
                "private or local IP is forbidden".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(_) => {
            if normalized.len() > 253 {
                return Err(ManifestError::InvalidDownloadUrl(
                    "host is too long".to_owned(),
                ));
            }
            let labels: Vec<&str> = normalized.split('.').collect();
            if labels
                .last()
                .is_some_and(|label| label.as_bytes().first().is_some_and(u8::is_ascii_digit))
            {
                return Err(ManifestError::InvalidDownloadUrl(
                    "non-standard numeric host is forbidden".to_owned(),
                ));
            }
            for label in labels {
                if label.is_empty()
                    || label.len() > 63
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    || !label
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                    || !label
                        .as_bytes()
                        .last()
                        .is_some_and(u8::is_ascii_alphanumeric)
                {
                    return Err(ManifestError::InvalidDownloadUrl(
                        "invalid RFC 1123 DNS label".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn is_forbidden_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_link_local()
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 224
                || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
                || (ip.octets()[0] == 169 && ip.octets()[1] == 254)
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || is_ipv4_mapped_forbidden(ip)
        }
    }
}

fn is_ipv4_mapped_forbidden(address: Ipv6Addr) -> bool {
    address
        .to_ipv4_mapped()
        .is_some_and(|ip| is_forbidden_ip(IpAddr::V4(ip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_precedence_is_semantic() {
        let beta: SemVer = "1.0.0-beta.1".parse().expect("valid version");
        let release: SemVer = "1.0.0".parse().expect("valid version");
        assert!(beta < release);
        assert!("1.10.0".parse::<SemVer>().expect("valid") > "1.2.0".parse().expect("valid"));
        let build_a: SemVer = "1.0.0+build-a".parse().expect("valid version");
        let build_b: SemVer = "1.0.0+build-b".parse().expect("valid version");
        assert_eq!(build_a, build_b);
        assert_eq!(build_a.cmp(&build_b), Ordering::Equal);
    }

    #[test]
    fn rejects_private_download_hosts() {
        for url in [
            "http://example.com/a",
            "https://127.0.0.1/a",
            "https://0.1.2.3/a",
            "https://10.1.2.3/a",
            "https://100.64.0.1/a",
            "https://169.254.169.254/a",
            "https://[::1]:443/a",
            "https://[::ffff:127.0.0.1]/a",
            "https://[::ffff:169.254.169.254]/a",
            "https://224.0.0.1/a",
            "https://2130706433/a",
            "https://2852039166/a",
            "https://0x7f000001/a",
            "https://0177.0.0.1/a",
            "https://127.1/a",
            "https://127.0.0x0.1/a",
            "https://foo_bar.example/a",
            "https://-bad.example/a",
            "https://bad-.example/a",
            "https://foo.localhost/a",
            "https://localhost./a",
            "https://foo.internal/a",
            "https://foo.internal./a",
        ] {
            assert!(validate_download_url(url).is_err(), "{url}");
        }
        assert!(validate_download_url("https://updates.example.com/a").is_ok());
    }

    #[test]
    fn signed_payload_rejects_single_byte_tampering_and_unknown_fields() {
        use ed25519_dalek::SigningKey;
        use std::collections::{HashMap, HashSet};

        let key = SigningKey::from_bytes(&[11; 32]);
        let bytes = b"payload";
        let manifest = ReleaseManifest {
            schema_version: 1,
            version: "1.1.0".parse().expect("version"),
            channel: ReleaseChannel::Stable,
            published_at_unix_ms: 1,
            min_supported_version: "0.0.0".parse().expect("version"),
            release_notes: "notes".to_owned(),
            artifacts: vec![ReleaseArtifact {
                platform: TargetPlatform::current().expect("platform"),
                url: "https://updates.example.com/a".to_owned(),
                sha256: hex::encode(Sha256::digest(bytes)),
                size_bytes: bytes.len() as u64,
            }],
        };
        let mut signed = SignedReleaseManifest::sign(manifest, "key", &key);
        let mut trusted = HashMap::new();
        trusted.insert("key".to_owned(), key.verifying_key());
        signed
            .verify_signature(&trusted, &HashSet::new())
            .expect("valid signature");
        let replacement = if &signed.signature_hex[..1] == "0" {
            "1"
        } else {
            "0"
        };
        signed.signature_hex.replace_range(0..1, replacement);
        assert!(matches!(
            signed.verify_signature(&trusted, &HashSet::new()),
            Err(ManifestError::SignatureVerificationFailed)
                | Err(ManifestError::InvalidSignatureEncoding)
        ));
        let unknown = r#"{
            "schema_version":1,"version":"1.1.0","channel":"stable",
            "published_at_unix_ms":1,"min_supported_version":"0.0.0",
            "release_notes":"notes","artifacts":[],"unexpected":true
        }"#;
        assert!(serde_json::from_str::<ReleaseManifest>(unknown).is_err());
    }
}
