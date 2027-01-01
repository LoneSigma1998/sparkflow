use super::StoreError;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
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
pub(super) fn parse_semver(v: &str) -> Result<(u64, u64, u64), StoreError> {
    let (without_build, build) = v.split_once('+').map_or((v, None), |(x, y)| (x, Some(y)));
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
        .map_or((without_build, None), |(x, y)| (x, Some(y)));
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
        return Err(StoreError::InvalidSemver(v.into()));
    }
    let mut p = core.split('.');
    let n = [p.next(), p.next(), p.next()];
    if p.next().is_some() || n.iter().any(|x| x.is_none()) {
        return Err(StoreError::InvalidSemver(v.into()));
    }
    let mut o = [0; 3];
    for (i, x) in n.into_iter().enumerate() {
        let x = x.unwrap();
        if x.is_empty()
            || (x.len() > 1 && x.starts_with('0'))
            || !x.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(StoreError::InvalidSemver(v.into()));
        }
        o[i] = x.parse().map_err(|_| StoreError::InvalidSemver(v.into()))?;
    }
    Ok((o[0], o[1], o[2]))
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
pub(super) fn atomic_write(path: &Path, b: &[u8]) -> Result<(), StoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| StoreError::InvalidState("path has no parent".into()))?;
    fs::create_dir_all(parent)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|x| x.to_str()).unwrap_or("state"),
        nonce
    ));
    let mut f = fs::File::create(&temp)?;
    f.write_all(b)?;
    f.sync_all()?;
    fs::rename(temp, path)?;
    Ok(())
}
pub(super) fn validate_outbound_url(url: &str) -> Result<(), StoreError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| StoreError::InvalidSource("outbound sources require https://".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') || authority.contains(['\\', ' ', '\n', '\r', '\t']) {
        return Err(StoreError::InvalidSource("malformed registry URL".into()));
    }
    let host = if let Some(x) = authority.strip_prefix('[') {
        x.split(']').next().unwrap_or_default()
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                authority
            }
        })
    };
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
    {
        return Err(StoreError::InvalidSource(
            "private or local host rejected".into(),
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_private_or_reserved(ip)
    {
        return Err(StoreError::InvalidSource(
            "private or reserved address rejected".into(),
        ));
    }
    Ok(())
}
fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip == Ipv4Addr::UNSPECIFIED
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
        }
    }
}
