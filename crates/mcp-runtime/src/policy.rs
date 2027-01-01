//! Default-deny MCP client outbound policy and bounded sliding-window limits.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, Ipv6Addr},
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
        is_loopback_host(&self.host) || is_forbidden_private_or_special_host(&self.host)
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
        let loopback = is_loopback_host(&endpoint.host);
        if loopback && !self.allow_loopback {
            return Err(PolicyError::PrivateAddress(endpoint.host));
        }
        if !loopback && is_forbidden_private_or_special_host(&endpoint.host) {
            return Err(PolicyError::PrivateAddress(endpoint.host));
        }
        if endpoint.scheme == "http" && !loopback {
            return Err(PolicyError::InsecureRemoteHttp);
        }
        if !loopback
            && !self
                .allowed_domains
                .iter()
                .any(|domain| domain.eq_ignore_ascii_case(&endpoint.host))
        {
            return Err(PolicyError::DomainNotAllowed(endpoint.host));
        }
        Ok(endpoint)
    }

    pub fn validate_resolved_ips(&self, ips: &[IpAddr]) -> Result<(), PolicyError> {
        if ips.is_empty() {
            return Err(PolicyError::InvalidEndpoint);
        }
        for ip in ips {
            if is_loopback_ip(*ip) {
                if !self.allow_loopback {
                    return Err(PolicyError::PrivateAddress(ip.to_string()));
                }
            } else if is_forbidden_private_or_special_ip(*ip) {
                return Err(PolicyError::PrivateAddress(ip.to_string()));
            }
        }
        Ok(())
    }

    pub fn validate_resolved_ips_for_endpoint(
        &self,
        endpoint: &Endpoint,
        ips: &[IpAddr],
    ) -> Result<(), PolicyError> {
        if ips.is_empty() {
            return Err(PolicyError::InvalidEndpoint);
        }
        let endpoint_loopback = is_loopback_host(&endpoint.host);
        if endpoint_loopback && !self.allow_loopback {
            return Err(PolicyError::PrivateAddress(endpoint.host.clone()));
        }
        for ip in ips {
            if is_loopback_ip(*ip) {
                if !endpoint_loopback {
                    return Err(PolicyError::PrivateAddress(ip.to_string()));
                }
            } else if is_forbidden_private_or_special_ip(*ip) || endpoint_loopback {
                return Err(PolicyError::PrivateAddress(ip.to_string()));
            }
        }
        Ok(())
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

fn strip_ipv6_zone(host: &str) -> &str {
    host.split_once('%').map_or(host, |(address, _)| address)
}

fn parse_ip_host(host: &str) -> Option<IpAddr> {
    IpAddr::from_str(strip_ipv6_zone(host.trim_matches(['[', ']']))).ok()
}

pub fn is_loopback_host(host: &str) -> bool {
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    parse_ip_host(&host).is_some_and(is_loopback_ip)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 127,
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.octets()[0] == 127)
        }
    }
}

pub fn is_forbidden_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, _, _] = ip.octets();
            first == 0
                || ip.is_private()
                || (first == 100 && (64..=127).contains(&second))
                || (first == 169 && second == 254)
                || (224..=255).contains(&first)
                || (first == 198 && (18..=19).contains(&second))
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_multicast()
                || is_unique_local(ip)
                || is_ipv6_link_local(ip)
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| is_forbidden_private_or_special_ip(IpAddr::V4(mapped)))
        }
    }
}

fn is_forbidden_private_or_special_host(host: &str) -> bool {
    parse_ip_host(host).is_some_and(is_forbidden_private_or_special_ip)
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
    [
        "clipboard",
        "keychain",
        "dpapi",
        "secret",
        "credential",
        "password",
        "private_key",
    ]
    .iter()
    .any(|word| name.contains(word) || resource.contains(word))
        || name.contains("fs.root")
        || resource.contains("fs.root")
        || is_full_disk_path(&name)
        || is_full_disk_path(&resource)
}

fn is_full_disk_path(resource: &str) -> bool {
    let stripped = resource.strip_prefix("file://").unwrap_or(resource);
    let normalized = stripped.replace('\\', "/");
    if !normalized.is_empty() && normalized.chars().all(|character| character == '/') {
        return true;
    }
    let has_trailing_separator = normalized.ends_with('/');
    let normalized = normalized.trim_end_matches('/').to_owned();
    if normalized.is_empty() {
        return !stripped.is_empty();
    }
    let lowercase = normalized.to_ascii_lowercase();
    if lowercase == "~" || lowercase == "/root" {
        return true;
    }
    let segments = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if (lowercase.starts_with("/users/") || lowercase.starts_with("/home/")) && segments.len() == 2
    {
        return true;
    }
    if ["/etc", "/system", "/volumes"]
        .iter()
        .any(|root| lowercase == *root)
    {
        return true;
    }
    let bytes = normalized.as_bytes();
    let drive_root = (bytes.len() == 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && has_trailing_separator)
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/');
    let user_drive_root = bytes.len() > 9
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && lowercase
            .get(2..)
            .is_some_and(|rest| rest.starts_with("/users/"))
        && lowercase.get(9..).is_some_and(|rest| !rest.contains('/'));
    drive_root || user_drive_root || lowercase.starts_with("//")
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
        assert!(is_sensitive_capability("fs.root", "resource"));
        assert!(is_sensitive_capability("fs.read", "/"));
        for resource in [
            "/users/alice/",
            "/home/alice",
            "/root/",
            "~",
            "/etc/",
            "/system",
            "/volumes/",
            "C:/users/alice/",
        ] {
            assert!(is_sensitive_capability("fs.read", resource), "{resource}");
        }
        assert!(is_sensitive_capability("fs.read", "C:\\"));
        assert!(is_sensitive_capability("fs.read", "\\\\server\\share"));
        assert!(is_sensitive_capability("fs.read", "file:///home/alice/"));
        assert!(is_sensitive_capability("password.read", "/tmp/safe.txt"));
        assert!(!is_sensitive_capability("fs.read", "C:"));
        assert!(!is_sensitive_capability("fs.read", "C:\\dir\\safe.txt"));
        assert!(!is_sensitive_capability(
            "fs.read",
            "/home/alice/docs/file.txt"
        ));
    }

    #[test]
    fn loopback_opt_in_never_allows_private_or_special_ranges() {
        let policy = ClientPolicy {
            allow_loopback: true,
            allowed_schemes: vec!["https".into(), "http".into()],
            ..ClientPolicy::default()
        };
        for endpoint in [
            "https://169.254.169.254/",
            "https://192.168.1.1/",
            "https://10.0.0.1/",
            "https://0.0.0.0/",
            "https://100.64.0.1/",
            "https://[fe80::1%25en0]/",
            "https://[::ffff:169.254.169.254]/",
        ] {
            assert!(
                matches!(
                    policy.validate_endpoint(endpoint),
                    Err(PolicyError::PrivateAddress(_))
                ),
                "{endpoint}"
            );
        }
        assert!(policy.validate_endpoint("http://localhost:8080/").is_ok());
        assert!(
            policy
                .validate_endpoint("http://sub.localhost:8080/")
                .is_ok()
        );
    }

    #[test]
    fn resolved_ip_validation_rejects_dns_rebinding_targets() {
        let policy = ClientPolicy {
            allow_loopback: true,
            ..ClientPolicy::default()
        };
        for text in [
            "169.254.169.254",
            "192.168.1.1",
            "10.0.0.1",
            "0.0.0.0",
            "100.64.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip = IpAddr::from_str(text).expect("test IP");
            assert!(
                matches!(
                    policy.validate_resolved_ips(&[ip]),
                    Err(PolicyError::PrivateAddress(_))
                ),
                "{text}"
            );
        }
        assert!(
            policy
                .validate_resolved_ips(&[IpAddr::from_str("127.0.0.1").expect("loopback")])
                .is_ok()
        );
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
