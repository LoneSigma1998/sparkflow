//! URL and local filesystem path validation helpers for [`crate::executor`].

use crate::executor::ActionError;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component as PathComponent, Path},
};

const MAX_PATH_BYTES: usize = 4_096;
const MAX_URL_BYTES: usize = 4_096;

/// Validates that a URL uses strict `https://` and does not target loopback,
/// private networks, link-local metadata endpoints, or credential-bearing authorities.
pub fn validate_https_url(raw: &str) -> Result<String, ActionError> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES {
        return Err(ActionError::InvalidUrl("URL length out of bounds".into()));
    }
    if raw.bytes().any(|b| {
        b <= 0x1f
            || b == 0x7f
            || b.is_ascii_whitespace()
            || matches!(b, b'<' | b'>' | b'"' | b'`' | b'^' | b'|' | b'\\')
    }) {
        return Err(ActionError::InvalidUrl(
            "URL contains forbidden control or shell characters".into(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(ActionError::InvalidUrl(
            "only https:// URLs are permitted".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(ActionError::InvalidUrl(
            "URL authority is empty or contains credentials".into(),
        ));
    }
    let host = extract_host(authority)?;
    if is_disallowed_host(host) {
        return Err(ActionError::InvalidUrl(format!(
            "URL host {host} is not allowed"
        )));
    }
    Ok(raw.to_owned())
}

fn extract_host(authority: &str) -> Result<&str, ActionError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((addr, remainder)) = after_open.split_once(']') else {
            return Err(ActionError::InvalidUrl("malformed IPv6 host".into()));
        };
        if !remainder.is_empty() && !remainder.starts_with(':') {
            return Err(ActionError::InvalidUrl("malformed IPv6 port".into()));
        }
        return Ok(addr);
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    if host.is_empty() {
        return Err(ActionError::InvalidUrl("empty host".into()));
    }
    Ok(host)
}

fn is_disallowed_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.contains("..")
        || lower.starts_with('.')
        || lower.ends_with('.')
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_private_or_special_ip(ip);
    }
    if !lower.contains('.') {
        return true;
    }
    !lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_v4(v4),
        IpAddr::V6(v6) => is_private_or_special_v6(v6),
    }
}

fn is_private_or_special_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
}

fn is_private_or_special_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_private_or_special_v4(v4);
    }
    let first = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
}

pub fn validate_path(raw: &str, reject_windows_shell_meta: bool) -> Result<String, ActionError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(ActionError::InvalidPath("path length out of bounds".into()));
    }
    if raw.starts_with('-') {
        return Err(ActionError::InvalidPath(
            "path must not start with '-'".into(),
        ));
    }
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(ActionError::InvalidPath(
            "path contains forbidden control characters".into(),
        ));
    }
    if reject_windows_shell_meta
        && raw.bytes().any(|b| {
            matches!(
                b,
                b'&' | b'|' | b';' | b'<' | b'>' | b'^' | b'%' | b'"' | b'`'
            )
        })
    {
        return Err(ActionError::InvalidPath(
            "path contains Windows shell metacharacters".into(),
        ));
    }
    if Path::new(raw)
        .components()
        .any(|component| matches!(component, PathComponent::ParentDir))
    {
        return Err(ActionError::InvalidPath(
            "path traversal ('..') is forbidden".into(),
        ));
    }
    Ok(raw.to_owned())
}
