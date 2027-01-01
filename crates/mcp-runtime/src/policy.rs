//! Default-deny MCP client outbound policy and bounded sliding-window limits.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    time::{Duration, Instant},
};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("tool is not in the allowlist: {0}")]
    ToolNotAllowed(String),
    #[error("endpoint must include a valid scheme and host")]
    InvalidEndpoint,
    #[error("outbound scheme is not allowed: {0}")]
    SchemeNotAllowed(String),
    #[error("remote HTTP is forbidden unless the endpoint is loopback and explicitly allowed")]
    InsecureRemoteHttp,
    #[error("endpoint domain is not in the allowlist: {0}")]
    DomainNotAllowed(String),
    #[error("private, link-local, or loopback endpoint is forbidden: {0}")]
    PrivateAddress(String),
    #[error("call rate limit exceeded")]
    RateLimited,
    #[error("response exceeds {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
}

impl Endpoint {
    pub fn parse(value: &str) -> Result<Self, PolicyError> {
        let (scheme, rest) = value
            .split_once("://")
            .ok_or(PolicyError::InvalidEndpoint)?;
        if scheme.is_empty() || rest.is_empty() {
            return Err(PolicyError::InvalidEndpoint);
        }
        let Some(authority) = rest.split(['/', '?', '#']).next() else {
            return Err(PolicyError::InvalidEndpoint);
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(PolicyError::InvalidEndpoint);
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (host, tail) = stripped
                .split_once(']')
                .ok_or(PolicyError::InvalidEndpoint)?;
            let port = if tail.is_empty() {
                None
            } else {
                Some(parse_port(
                    tail.strip_prefix(':').ok_or(PolicyError::InvalidEndpoint)?,
                )?)
            };
            (host.to_ascii_lowercase(), port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if host.contains(':') {
                (authority.to_ascii_lowercase(), None)
            } else {
                (host.to_ascii_lowercase(), Some(parse_port(port)?))
            }
        } else {
            (authority.to_ascii_lowercase(), None)
        };
        if host.is_empty() || host.contains(' ') || host.contains('\\') {
            return Err(PolicyError::InvalidEndpoint);
        }
        Ok(Self {
            scheme: scheme.to_ascii_lowercase(),
            host: host.trim_end_matches('.').to_owned(),
            port,
        })
    }

    pub fn is_loopback_or_private(&self) -> bool {
        is_loopback_or_private_host(&self.host)
    }
}

fn parse_port(value: &str) -> Result<u16, PolicyError> {
    value
        .parse::<u16>()
        .map_err(|_| PolicyError::InvalidEndpoint)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientPolicy {
    pub tool_allowlist: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub allowed_schemes: Vec<String>,
    #[serde(default)]
    pub allow_loopback: bool,
    #[serde(default = "default_rate")]
    pub max_calls_per_minute: usize,
    #[serde(default = "default_limit")]
    pub max_response_bytes: usize,
    #[serde(default = "default_limit")]
    pub max_frame_bytes: usize,
    #[serde(default = "default_policy_version")]
    pub policy_version: String,
    #[serde(default = "default_signer")]
    pub signer: String,
    #[serde(default = "default_workflow_hash")]
    pub workflow_hash: String,
    #[serde(default = "default_dependency_hash")]
    pub dependency_lock_hash: String,
}

fn default_rate() -> usize {
    60
}
fn default_limit() -> usize {
    256 * 1024
}
fn default_policy_version() -> String {
    "mcp-v1".to_owned()
}
fn default_signer() -> String {
    "sparkflow-mcp-client".to_owned()
}
fn default_workflow_hash() -> String {
    "mcp-client".to_owned()
}
fn default_dependency_hash() -> String {
    "mcp-client-dependencies".to_owned()
}

impl Default for ClientPolicy {
    fn default() -> Self {
        Self {
            tool_allowlist: Vec::new(),
            allowed_domains: Vec::new(),
            allowed_schemes: vec!["https".to_owned()],
            allow_loopback: false,
            max_calls_per_minute: default_rate(),
            max_response_bytes: default_limit(),
            max_frame_bytes: default_limit(),
            policy_version: default_policy_version(),
            signer: default_signer(),
            workflow_hash: default_workflow_hash(),
            dependency_lock_hash: default_dependency_hash(),
        }
    }
}

impl ClientPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.max_calls_per_minute == 0
            || self.max_response_bytes == 0
            || self.max_frame_bytes == 0
        {
            return Err(PolicyError::InvalidPolicy(
                "limits must be positive".to_owned(),
            ));
        }
        if self
            .tool_allowlist
            .iter()
            .any(|name| name.trim().is_empty())
        {
            return Err(PolicyError::InvalidPolicy(
                "tool allowlist contains an empty name".to_owned(),
            ));
        }
        if self
            .allowed_domains
            .iter()
            .any(|domain| domain.trim().is_empty() || domain.contains('*'))
        {
            return Err(PolicyError::InvalidPolicy(
                "domain allowlist must contain exact names".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn allows_tool(&self, name: &str) -> bool {
        self.tool_allowlist.iter().any(|allowed| allowed == name)
    }

    pub fn validate_endpoint(&self, endpoint: &str) -> Result<Endpoint, PolicyError> {
        let endpoint = Endpoint::parse(endpoint)?;
        if !self
            .allowed_schemes
            .iter()
            .any(|scheme| scheme.eq_ignore_ascii_case(&endpoint.scheme))
        {
            return Err(PolicyError::SchemeNotAllowed(endpoint.scheme));
        }
        let private = endpoint.is_loopback_or_private();
        if private && !self.allow_loopback {
            return Err(PolicyError::PrivateAddress(endpoint.host));
        }
        if endpoint.scheme == "http" && !private {
            return Err(PolicyError::InsecureRemoteHttp);
        }
        if !private
            && !self
                .allowed_domains
                .iter()
                .any(|domain| domain.eq_ignore_ascii_case(&endpoint.host))
        {
            return Err(PolicyError::DomainNotAllowed(endpoint.host));
        }
        Ok(endpoint)
    }

    pub fn check_response_size(&self, size: usize) -> Result<(), PolicyError> {
        if size > self.max_response_bytes {
            return Err(PolicyError::ResponseTooLarge {
                limit: self.max_response_bytes,
            });
        }
        Ok(())
    }
}

fn is_loopback_or_private_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let Ok(address) = IpAddr::from_str(host.trim_matches(['[', ']'])) else {
        return false;
    };
    match address {
        IpAddr::V4(ip) => is_private_v4(ip),
        IpAddr::V6(ip) => {
            ip.to_ipv4_mapped().is_some_and(is_private_v4)
                || ip.is_loopback()
                || ip.is_unspecified()
                || is_unique_local(ip)
                || is_ipv6_link_local(ip)
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip == Ipv4Addr::new(169, 254, 169, 254)
}

fn is_unique_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}
fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[derive(Debug, Default)]
pub struct SlidingWindowRateLimiter {
    calls: VecDeque<Instant>,
}

impl SlidingWindowRateLimiter {
    pub fn check_and_record(&mut self, max_calls: usize, now: Instant) -> Result<(), PolicyError> {
        let window = Duration::from_secs(60);
        while self
            .calls
            .front()
            .is_some_and(|time| now.duration_since(*time) >= window)
        {
            self.calls.pop_front();
        }
        if self.calls.len() >= max_calls {
            return Err(PolicyError::RateLimited);
        }
        self.calls.push_back(now);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.calls.len()
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }
}

pub fn is_sensitive_capability(name: &str, resource: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let resource = resource.to_ascii_lowercase();
    ["clipboard.", "keychain.", "secrets.", "fs.root"]
        .iter()
        .any(|prefix| name.starts_with(prefix) || resource.starts_with(prefix))
        || name.contains("clipboard")
        || name.contains("keychain")
        || name.contains("secret")
        || is_full_disk_path(&resource)
}

fn is_full_disk_path(resource: &str) -> bool {
    let bytes = resource.as_bytes();
    let drive_root = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\');
    resource == "/"
        || resource == "\\"
        || resource.starts_with("/*")
        || resource.starts_with("//")
        || resource.starts_with("\\\\")
        || resource.starts_with("/users/") && resource.split('/').count() <= 3
        || drive_root
}

pub fn exact_allowlist(values: impl IntoIterator<Item = String>) -> HashSet<String> {
    values.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_http_and_private_addresses_are_rejected() {
        let policy = ClientPolicy {
            allowed_domains: vec!["example.test".into()],
            ..ClientPolicy::default()
        };
        assert!(matches!(
            policy.validate_endpoint("http://example.test/mcp"),
            Err(PolicyError::SchemeNotAllowed(_))
        ));
        assert!(matches!(
            policy.validate_endpoint("https://127.0.0.1:443/mcp"),
            Err(PolicyError::PrivateAddress(_))
        ));
    }

    #[test]
    fn explicit_loopback_requires_opt_in() {
        let policy = ClientPolicy {
            allow_loopback: true,
            allowed_schemes: vec!["http".into()],
            ..ClientPolicy::default()
        };
        assert!(policy.validate_endpoint("http://127.0.0.1:8080").is_ok());
    }

    #[test]
    fn mapped_private_ipv4_is_rejected() {
        let policy = ClientPolicy {
            allowed_domains: vec!["[::ffff:127.0.0.1]".into()],
            ..ClientPolicy::default()
        };
        assert!(matches!(
            policy.validate_endpoint("https://[::ffff:127.0.0.1]/mcp"),
            Err(PolicyError::PrivateAddress(_))
        ));
    }

    #[test]
    fn windows_and_unc_roots_are_sensitive() {
        assert!(is_sensitive_capability("fs.read", "C:\\"));
        assert!(is_sensitive_capability("fs.read", "\\\\server\\share"));
    }

    #[test]
    fn rate_limit_is_sliding_window() {
        let mut limiter = SlidingWindowRateLimiter::default();
        let now = Instant::now();
        assert!(limiter.check_and_record(2, now).is_ok());
        assert!(limiter.check_and_record(2, now).is_ok());
        assert_eq!(
            limiter.check_and_record(2, now),
            Err(PolicyError::RateLimited)
        );
        assert!(
            limiter
                .check_and_record(2, now + Duration::from_secs(61))
                .is_ok()
        );
    }
}
