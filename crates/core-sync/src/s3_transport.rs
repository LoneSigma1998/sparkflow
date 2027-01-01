use crate::model::{EncryptedBlob, Manifest, SyncError};
use crate::policy::RemoteEndpointPolicy;
use crate::transport::{
    HttpClient, HttpResponse, SyncTransport, ensure_blob_allowed, etag_headers, validate_blob_id,
    validate_http_response,
};
use crate::webdav::parse_xml_keys;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3AddressingStyle {
    Path,
    VirtualHost,
}

pub struct S3SyncTransport<H: HttpClient> {
    client: H,
    policy: RemoteEndpointPolicy,
    bucket: String,
    region: String,
    access_key: String,
    secret_key: String,
    style: S3AddressingStyle,
    timestamp: Mutex<Option<String>>,
    etags: Mutex<BTreeMap<String, String>>,
}
impl<H: HttpClient> S3SyncTransport<H> {
    pub fn new(
        client: H,
        endpoint: impl AsRef<str>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self, SyncError> {
        let bucket = bucket.into();
        validate_bucket(&bucket)?;
        let access_key = access_key.into();
        let secret_key = secret_key.into();
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(SyncError::InvalidObject(
                "S3 credentials are required".into(),
            ));
        }
        Ok(Self {
            client,
            policy: RemoteEndpointPolicy::new(endpoint)?,
            bucket,
            region: region.into(),
            access_key,
            secret_key,
            style: S3AddressingStyle::Path,
            timestamp: Mutex::new(None),
            etags: Mutex::new(BTreeMap::new()),
        })
    }
    pub fn with_addressing_style(mut self, style: S3AddressingStyle) -> Result<Self, SyncError> {
        if style == S3AddressingStyle::VirtualHost {
            let virtual_endpoint = format!("https://{}", self.policy.host_with_port());
            let virtual_endpoint = format!(
                "https://{}.{}",
                self.bucket,
                virtual_endpoint.trim_start_matches("https://")
            );
            self.policy = RemoteEndpointPolicy::new(virtual_endpoint)?;
        }
        self.style = style;
        Ok(self)
    }
    pub fn set_timestamp(&self, timestamp: impl Into<String>) -> Result<(), SyncError> {
        let timestamp = timestamp.into();
        if timestamp.len() != 16 || !timestamp.ends_with('Z') {
            return Err(SyncError::InvalidObject("invalid SigV4 timestamp".into()));
        }
        self.timestamp
            .lock()
            .map_err(|_| SyncError::Transport("timestamp lock poisoned".into()))?
            .replace(timestamp);
        Ok(())
    }
    pub fn policy(&self) -> &RemoteEndpointPolicy {
        &self.policy
    }
    fn timestamp(&self) -> String {
        self.timestamp
            .lock()
            .ok()
            .and_then(|value| value.clone())
            .unwrap_or_else(current_amz_timestamp)
    }
    fn key_url(&self, key: &str) -> Result<String, SyncError> {
        if key.contains("..") || key.starts_with('/') {
            return Err(SyncError::InvalidObject("invalid S3 object key".into()));
        }
        let url = if self.style == S3AddressingStyle::Path {
            self.policy.join(&format!("{}/{}", self.bucket, key))
        } else {
            self.policy.join(key)
        }?;
        if key.is_empty() && !url.ends_with('/') {
            Ok(format!("{url}/"))
        } else {
            Ok(url)
        }
    }
    fn host(&self) -> String {
        self.policy.host_with_port()
    }
    fn etag(&self, url: &str) -> Option<String> {
        self.etags.lock().ok().and_then(|map| map.get(url).cloned())
    }
    fn remember_etag(&self, url: &str, response: &HttpResponse) {
        if let Some(etag) = response.header("etag")
            && let Ok(mut map) = self.etags.lock()
        {
            map.insert(url.to_owned(), etag.to_owned());
        }
    }
    fn request(
        &self,
        method: &str,
        url: String,
        query: &str,
        body: &[u8],
        extra: Vec<(String, String)>,
    ) -> Result<HttpResponse, SyncError> {
        let payload_hash = hex::encode(Sha256::digest(body));
        let timestamp = self.timestamp();
        let short_date = &timestamp[..8];
        let mut headers = vec![
            ("host".into(), self.host()),
            ("x-amz-content-sha256".into(), payload_hash.clone()),
            ("x-amz-date".into(), timestamp.clone()),
        ];
        headers.extend(extra);
        let (signed_headers, signature) = sigv4_signature(
            method,
            &url,
            query,
            &headers,
            &payload_hash,
            &timestamp,
            short_date,
            &self.region,
            &self.access_key,
            &self.secret_key,
        )?;
        headers.push(("Authorization".into(), format!("AWS4-HMAC-SHA256 Credential={}/{}/{}/s3/aws4_request, SignedHeaders={}, Signature={}", self.access_key, short_date, self.region, signed_headers, signature)));
        let full_url = if query.is_empty() {
            url
        } else {
            format!("{}?{}", url, query)
        };
        let response = self
            .client
            .request(method, &full_url, &headers, body, self.policy.timeout())
            .map_err(|_| SyncError::Transport("S3 request failed".into()))?;
        validate_http_response(response, &self.policy)
    }
}
impl<H: HttpClient> SyncTransport for S3SyncTransport<H> {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        ensure_blob_allowed(&blob)?;
        let key = format!(
            "objects/{}.json",
            URL_SAFE_NO_PAD.encode(blob.object_id.as_bytes())
        );
        let url = self.key_url(&key)?;
        let body = serde_json::to_vec(&blob).map_err(|_| SyncError::Encryption)?;
        let response = self.request(
            "PUT",
            url.clone(),
            "",
            &body,
            etag_headers(self.etag(&url).as_deref()),
        )?;
        if response.status == 412 {
            return Err(SyncError::Conflict("S3 ETag conflict".into()));
        }
        if !(200..=299).contains(&response.status) {
            return Err(SyncError::Transport("S3 PUT failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(())
    }
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        crate::model::transfer_key_is_allowed(object_id)?;
        let key = format!(
            "objects/{}.json",
            URL_SAFE_NO_PAD.encode(object_id.as_bytes())
        );
        let url = self.key_url(&key)?;
        let response = self.request("GET", url.clone(), "", &[], Vec::new())?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status == 412 {
            return Err(SyncError::Conflict("S3 ETag conflict".into()));
        }
        if response.status != 200 {
            return Err(SyncError::Transport("S3 GET failed".into()));
        }
        self.remember_etag(&url, &response);
        serde_json::from_slice(&response.body)
            .map(Some)
            .map_err(|_| SyncError::Decryption)
    }
    fn list(&self) -> Result<Vec<String>, SyncError> {
        let url = self.key_url("")?;
        let response =
            self.request("GET", url, "list-type=2&prefix=objects%2F", &[], Vec::new())?;
        if response.status != 200 {
            return Err(SyncError::Transport("S3 LIST failed".into()));
        }
        Ok(parse_xml_keys(&response.body, "objects/", ".json"))
    }
    fn delete_object(&self, object_id: &str) -> Result<(), SyncError> {
        crate::model::transfer_key_is_allowed(object_id)?;
        let key = format!(
            "objects/{}.json",
            URL_SAFE_NO_PAD.encode(object_id.as_bytes())
        );
        let url = self.key_url(&key)?;
        let response = self.request(
            "DELETE",
            url.clone(),
            "",
            &[],
            etag_headers(self.etag(&url).as_deref()),
        )?;
        if response.status == 404 || response.status == 204 || response.status == 200 {
            return Ok(());
        }
        if response.status == 412 {
            return Err(SyncError::Conflict("S3 ETag conflict".into()));
        }
        Err(SyncError::Transport("S3 DELETE failed".into()))
    }
    fn put_blob(&self, blob_id: &str, bytes: &[u8]) -> Result<(), SyncError> {
        validate_blob_id(blob_id, bytes)?;
        let key = format!("blobs/{}.bin", URL_SAFE_NO_PAD.encode(blob_id.as_bytes()));
        let url = self.key_url(&key)?;
        let response = self.request(
            "PUT",
            url.clone(),
            "",
            bytes,
            etag_headers(self.etag(&url).as_deref()),
        )?;
        if response.status == 412 {
            return Err(SyncError::Conflict("S3 blob ETag conflict".into()));
        }
        if !(200..=299).contains(&response.status) {
            return Err(SyncError::Transport("S3 blob PUT failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(())
    }
    fn get_blob(&self, blob_id: &str) -> Result<Option<Vec<u8>>, SyncError> {
        validate_blob_id(blob_id, &[])?;
        let key = format!("blobs/{}.bin", URL_SAFE_NO_PAD.encode(blob_id.as_bytes()));
        let url = self.key_url(&key)?;
        let response = self.request("GET", url.clone(), "", &[], Vec::new())?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status != 200 {
            return Err(SyncError::Transport("S3 blob GET failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(Some(response.body))
    }
    fn put_manifest(&self, manifest: &Manifest) -> Result<(), SyncError> {
        crate::model::transfer_key_is_allowed(&manifest.manifest_id)?;
        let url = self.key_url("manifest.json")?;
        let body = serde_json::to_vec(manifest).map_err(|_| SyncError::Encryption)?;
        let response = self.request(
            "PUT",
            url.clone(),
            "",
            &body,
            etag_headers(self.etag(&url).as_deref()),
        )?;
        if response.status == 412 {
            return Err(SyncError::Conflict("S3 manifest ETag conflict".into()));
        }
        if !(200..=299).contains(&response.status) {
            return Err(SyncError::Transport("S3 manifest PUT failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(())
    }
    fn get_manifest(&self) -> Result<Option<Manifest>, SyncError> {
        let response = self.request("GET", self.key_url("manifest.json")?, "", &[], Vec::new())?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status != 200 {
            return Err(SyncError::Transport("S3 manifest GET failed".into()));
        }
        serde_json::from_slice(&response.body)
            .map(Some)
            .map_err(|_| SyncError::Decryption)
    }
}

fn validate_bucket(bucket: &str) -> Result<(), SyncError> {
    if bucket.is_empty()
        || bucket.len() > 63
        || bucket.starts_with('-')
        || bucket.ends_with('-')
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(SyncError::InvalidObject("invalid S3 bucket".into()));
    }
    Ok(())
}
fn current_amz_timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = seconds / 86_400;
    let (year, month, day) = civil_date(days as i64);
    let hour = (seconds % 86_400) / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}
fn civil_date(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

#[allow(clippy::too_many_arguments)]
pub fn sigv4_signature(
    method: &str,
    url: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    timestamp: &str,
    short_date: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
) -> Result<(String, String), SyncError> {
    if timestamp.len() != 16
        || short_date.len() != 8
        || method.is_empty()
        || access_key.is_empty()
        || secret_key.is_empty()
    {
        return Err(SyncError::InvalidObject("invalid SigV4 input".into()));
    }
    let host = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
        .ok_or_else(|| SyncError::InvalidObject("SigV4 host is required".into()))?;
    let mut canonical_headers = BTreeMap::new();
    for (key, value) in headers {
        canonical_headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
    }
    let signed_headers = canonical_headers
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(";");
    let header_text = canonical_headers
        .iter()
        .map(|(key, value)| format!("{key}:{value}\n"))
        .collect::<String>();
    let canonical_uri = canonical_uri(url)?;
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        query,
        header_text,
        signed_headers,
        payload_hash
    );
    let scope = format!("{short_date}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_bytes(
        format!("AWS4{secret_key}").as_bytes(),
        short_date.as_bytes(),
    )?;
    let k_region = hmac_bytes(&k_date, region.as_bytes())?;
    let k_service = hmac_bytes(&k_region, b"s3")?;
    let k_signing = hmac_bytes(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_bytes(&k_signing, string_to_sign.as_bytes())?);
    let _ = host;
    Ok((signed_headers, signature))
}
fn hmac_bytes(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SyncError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| SyncError::Encryption)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}
pub(crate) fn canonical_uri(url: &str) -> Result<String, SyncError> {
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/').map(|(_, path)| path))
        .unwrap_or_default();
    let path = path.split(['?', '#']).next().unwrap_or_default();
    if path.is_empty() {
        return Ok("/".into());
    }
    let mut canonical = String::from("/");
    canonical.push_str(
        &path
            .split('/')
            .filter(|part| !part.is_empty())
            .map(percent_encode)
            .collect::<Vec<_>>()
            .join("/"),
    );
    if path.ends_with('/') {
        canonical.push('/');
    }
    Ok(canonical)
}
fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
