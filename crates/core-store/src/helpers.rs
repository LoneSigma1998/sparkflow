use super::StoreError;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) fn validate_component(v: &str, label: &str) -> Result<(), StoreError> {
    if v == "." || v == ".." || v.contains('/') || v.contains('\\') || v.contains('\0') {
        return Err(StoreError::InvalidManifest(format!("invalid {label}")));
    }
    Ok(())
}
pub(super) fn validate_sha256(v: &str, field: &str) -> Result<(), StoreError> {
    if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StoreError::InvalidSha256 {
            field: field.into(),
        });
    }
    Ok(())
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreIdentifier>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
enum PreIdentifier {
    Numeric(u64),
    Alpha(String),
}
impl Ord for PreIdentifier {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}
impl PartialOrd for PreIdentifier {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}
impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
pub(super) fn parse_semver(v: &str) -> Result<SemVer, StoreError> {
    let (without_build, build) = v
        .split_once('+')
        .map_or((v, None), |(core, build)| (core, Some(build)));
    if let Some(build) = build
        && (build.is_empty()
            || build.split('.').any(|part| {
                part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return Err(StoreError::InvalidSemver(v.into()));
    }
    let (core, pre) = without_build
        .split_once('-')
        .map_or((without_build, None), |(core, pre)| (core, Some(pre)));
    let pre = if let Some(pre) = pre {
        if pre.is_empty() {
            return Err(StoreError::InvalidSemver(v.into()));
        }
        let mut identifiers = Vec::new();
        for part in pre.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(StoreError::InvalidSemver(v.into()));
            }
            if part.bytes().all(|b| b.is_ascii_digit()) {
                if part.len() > 1 && part.starts_with('0') {
                    return Err(StoreError::InvalidSemver(v.into()));
                }
                identifiers.push(PreIdentifier::Numeric(
                    part.parse()
                        .map_err(|_| StoreError::InvalidSemver(v.into()))?,
                ));
            } else {
                identifiers.push(PreIdentifier::Alpha(part.to_owned()));
            }
        }
        identifiers
    } else {
        Vec::new()
    };
    let parts: Vec<_> = core.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|part| {
            part.is_empty()
                || (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(StoreError::InvalidSemver(v.into()));
    }
    Ok(SemVer {
        major: parts[0]
            .parse()
            .map_err(|_| StoreError::InvalidSemver(v.into()))?,
        minor: parts[1]
            .parse()
            .map_err(|_| StoreError::InvalidSemver(v.into()))?,
        patch: parts[2]
            .parse()
            .map_err(|_| StoreError::InvalidSemver(v.into()))?,
        pre,
    })
}
pub(super) fn canonical_json_bytes(v: &Value) -> Result<Vec<u8>, StoreError> {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut e: Vec<_> = m.iter().collect();
                e.sort_by(|a, b| a.0.cmp(b.0));
                let mut s = Map::new();
                for (k, c) in e {
                    s.insert(k.clone(), sort(c));
                }
                Value::Object(s)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            _ => v.clone(),
        }
    }
    Ok(serde_json::to_vec(&sort(v))?)
}
pub(super) fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
pub(super) fn atomic_write(path: &Path, b: &[u8]) -> Result<(), StoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| StoreError::InvalidState("path has no parent".into()))?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|x| x.to_str()).unwrap_or("state"),
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = fs::File::create(&temp)?;
    f.write_all(b)?;
    f.sync_all()?;
    drop(f);
    fs::rename(temp, path)?;
    Ok(())
}
pub(super) fn validate_outbound_url(url: &str) -> Result<(), StoreError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| StoreError::InvalidSource("outbound sources require https://".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['\\', ' ', '\n', '\r', '\t', '@']) {
        return Err(StoreError::InvalidSource("malformed registry URL".into()));
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or_else(|| StoreError::InvalidSource("malformed IPv6 registry URL".into()))?;
        if !suffix.is_empty()
            && !suffix
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(StoreError::InvalidSource("invalid registry port".into()));
        }
        host.to_owned()
    } else if authority.matches(':').count() == 1 {
        let (host, port) = authority.split_once(':').unwrap();
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(StoreError::InvalidSource("invalid registry port".into()));
        }
        host.to_owned()
    } else {
        authority.to_owned()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
    {
        return Err(StoreError::InvalidSource(
            "private or local host rejected".into(),
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_reserved(ip) {
            return Err(StoreError::InvalidSource(
                "private or reserved address rejected".into(),
            ));
        }
        return Ok(());
    }
    validate_dns_host(&host)
}
fn validate_dns_host(host: &str) -> Result<(), StoreError> {
    if host.len() > 253 {
        return Err(StoreError::InvalidSource(
            "registry hostname is too long".into(),
        ));
    }
    let labels: Vec<_> = host.split('.').collect();
    if labels.is_empty()
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(StoreError::InvalidSource(
            "invalid RFC 1123 registry hostname".into(),
        ));
    }
    if labels
        .last()
        .is_some_and(|label| label.as_bytes().first().is_some_and(u8::is_ascii_digit))
    {
        return Err(StoreError::InvalidSource(
            "numeric-leading TLD rejected".into(),
        ));
    }
    Ok(())
}
fn is_private_or_reserved(ip: IpAddr) -> bool {
    if let IpAddr::V6(ipv6) = ip
        && let Some(ipv4) = ipv6.to_ipv4_mapped()
    {
        return is_private_or_reserved(IpAddr::V4(ipv4));
    }
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || o[0] == 0
                || o[0] >= 224
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ((ip.segments()[0] & 0xfe00) == 0xfc00)
                || ((ip.segments()[0] & 0xffc0) == 0xfe80)
                || ip.is_multicast()
        }
    }
}
