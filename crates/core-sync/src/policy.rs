use crate::model::SyncError;
use std::time::Duration;

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEndpointPolicy {
    endpoint: String,
    host: String,
    port: Option<u16>,
    max_response_bytes: usize,
    timeout: Duration,
}

impl RemoteEndpointPolicy {
    pub fn new(url: impl AsRef<str>) -> Result<Self, SyncError> {
        Self::with_limits(url, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT)
    }

    pub fn from_url(url: impl AsRef<str>) -> Result<Self, SyncError> {
        Self::new(url)
    }

    pub fn with_limits(
        url: impl AsRef<str>,
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<Self, SyncError> {
        let endpoint = url.as_ref();
        let (host, port) = parse_https_endpoint(endpoint)?;
        if max_response_bytes == 0 || max_response_bytes > MAX_RESPONSE_BYTES {
            return Err(SyncError::EndpointRejected("response size limit".into()));
        }
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(SyncError::EndpointRejected("timeout limit".into()));
        }
        Ok(Self {
            endpoint: endpoint.to_owned(),
            host,
            port,
            max_response_bytes,
            timeout,
        })
    }

    pub fn validate(url: impl AsRef<str>) -> Result<(), SyncError> {
        parse_https_endpoint(url.as_ref()).map(|_| ())
    }

    pub fn validate_url(url: impl AsRef<str>) -> Result<(), SyncError> {
        Self::validate(url)
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub(crate) fn host_with_port(&self) -> String {
        match self.port {
            Some(port) if port != 443 => format!("{}:{port}", self.host),
            _ => self.host.clone(),
        }
    }

    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    pub fn max_body_bytes(&self) -> usize {
        self.max_response_bytes()
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn request_timeout(&self) -> Duration {
        self.timeout()
    }

    pub(crate) fn join(&self, suffix: &str) -> Result<String, SyncError> {
        if suffix.contains('\0') || suffix.contains("..") || suffix.starts_with("//") {
            return Err(SyncError::InvalidObject(
                "invalid remote object path".into(),
            ));
        }
        let suffix = suffix.trim_start_matches('/');
        if suffix.is_empty() {
            return Ok(self.endpoint.trim_end_matches('/').to_owned());
        }
        Ok(format!(
            "{}/{}",
            self.endpoint.trim_end_matches('/'),
            suffix
        ))
    }
}

fn parse_https_endpoint(url: &str) -> Result<(String, Option<u16>), SyncError> {
    let Some(authority_and_path) = url.strip_prefix("https://") else {
        return Err(SyncError::EndpointRejected("HTTPS is required".into()));
    };
    if authority_and_path.is_empty()
        || authority_and_path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SyncError::EndpointRejected("invalid endpoint".into()));
    }
    let authority = authority_and_path
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(SyncError::EndpointRejected(
            "URL credentials are forbidden".into(),
        ));
    }
    if authority.starts_with('[') || authority.contains(']') {
        let Some(end) = authority.find(']') else {
            return Err(SyncError::EndpointRejected("invalid IPv6 host".into()));
        };
        let address = &authority[1..end];
        if address.to_ascii_lowercase().starts_with("::ffff:") {
            return Err(SyncError::EndpointRejected(
                "IPv4-mapped IPv6 is forbidden".into(),
            ));
        }
        return Err(SyncError::EndpointRejected(
            "IPv6 endpoints are unsupported".into(),
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && !host.contains(':') => {
            let port = port
                .parse::<u16>()
                .map_err(|_| SyncError::EndpointRejected("invalid port".into()))?;
            if port == 0 {
                return Err(SyncError::EndpointRejected("invalid port".into()));
            }
            (host, Some(port))
        }
        Some((_, "")) => return Err(SyncError::EndpointRejected("invalid port".into())),
        Some((_, _)) if authority.matches(':').count() > 1 => {
            return Err(SyncError::EndpointRejected("invalid host".into()));
        }
        _ => (authority, None),
    };
    let host = host.to_ascii_lowercase();
    validate_host(&host)?;
    Ok((host, port))
}

fn validate_host(host: &str) -> Result<(), SyncError> {
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.ends_with(".localhost")
        || host == "localhost"
        || host == "internal"
        || host.ends_with(".internal")
    {
        return Err(SyncError::EndpointRejected("private hostname".into()));
    }
    if host.contains('%') || host.contains("..") {
        return Err(SyncError::EndpointRejected("invalid host".into()));
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        let octets: Vec<_> = host.split('.').collect();
        if octets.len() != 4 || octets.iter().any(|part| part.is_empty()) {
            return Err(SyncError::EndpointRejected("malformed IPv4 address".into()));
        }
        let mut parsed = [0_u8; 4];
        for (index, part) in octets.iter().enumerate() {
            if part.len() > 1 && part.starts_with('0') {
                return Err(SyncError::EndpointRejected(
                    "non-canonical IPv4 address".into(),
                ));
            }
            parsed[index] = part
                .parse::<u8>()
                .map_err(|_| SyncError::EndpointRejected("malformed IPv4 address".into()))?;
        }
        if is_forbidden_ipv4(parsed) {
            return Err(SyncError::EndpointRejected("private IPv4 address".into()));
        }
    } else if (host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X' || c == '.'))
        || host.starts_with("0x")
    {
        return Err(SyncError::EndpointRejected(
            "numeric host is forbidden".into(),
        ));
    }
    let labels: Vec<_> = host.split('.').collect();
    if labels.len() > 1
        && labels.last().is_some_and(|label| {
            label
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_digit())
        })
    {
        return Err(SyncError::EndpointRejected(
            "numeric TLD is forbidden".into(),
        ));
    }
    if host.len() > 253 {
        return Err(SyncError::EndpointRejected("host is too long".into()));
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(SyncError::EndpointRejected("invalid host".into()));
        }
    }
    Ok(())
}

fn is_forbidden_ipv4(ip: [u8; 4]) -> bool {
    let [a, b, c, _] = ip;
    a == 0
        || a >= 224
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_policy_blocks_ssrf_and_credentials() {
        for endpoint in [
            "http://example.com",
            "https://127.0.0.1",
            "https://10.0.0.2",
            "https://100.64.0.1",
            "https://169.254.169.254",
            "https://thing.localhost",
            "https://service.internal",
            "https://0177.0.0.1",
            "https://127.0.0x0.1",
            "https://localhost.",
            "https://foo.internal.",
            "https://[::ffff:169.254.169.254]",
            "https://0.0.0.1",
            "https://224.0.0.1",
            "https://example.123",
            "https://user:secret@example.com",
        ] {
            assert!(
                RemoteEndpointPolicy::validate(endpoint).is_err(),
                "{endpoint}"
            );
        }
        assert!(RemoteEndpointPolicy::validate("https://sync.example.com").is_ok());
    }
}
