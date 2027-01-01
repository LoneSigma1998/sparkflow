use crate::model::{EncryptedBlob, Manifest, SyncError};
use crate::policy::RemoteEndpointPolicy;
use crate::transport::{
    HttpClient, HttpResponse, SyncTransport, decode_object_key, ensure_blob_allowed, etag_headers,
    unique_sorted, validate_blob_id, validate_http_response,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{collections::BTreeMap, sync::Mutex};

pub struct WebDavSyncTransport<H: HttpClient> {
    client: H,
    policy: RemoteEndpointPolicy,
    etags: Mutex<BTreeMap<String, String>>,
}
impl<H: HttpClient> WebDavSyncTransport<H> {
    pub fn new(client: H, endpoint: impl AsRef<str>) -> Result<Self, SyncError> {
        Ok(Self {
            client,
            policy: RemoteEndpointPolicy::new(endpoint)?,
            etags: Mutex::new(BTreeMap::new()),
        })
    }
    pub fn with_policy(client: H, policy: RemoteEndpointPolicy) -> Self {
        Self {
            client,
            policy,
            etags: Mutex::new(BTreeMap::new()),
        }
    }
    pub fn policy(&self) -> &RemoteEndpointPolicy {
        &self.policy
    }
    fn url(&self, suffix: &str) -> Result<String, SyncError> {
        self.policy.join(suffix)
    }
    fn request(
        &self,
        method: &str,
        url: String,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<HttpResponse, SyncError> {
        let response = self
            .client
            .request(method, &url, &headers, body, self.policy.timeout())
            .map_err(|_| SyncError::Transport("HTTP request failed".into()))?;
        validate_http_response(response, &self.policy)
    }
    fn object_url(&self, id: &str) -> Result<String, SyncError> {
        crate::model::transfer_key_is_allowed(id)?;
        self.url(&format!(
            "objects/{}.json",
            URL_SAFE_NO_PAD.encode(id.as_bytes())
        ))
    }
    fn blob_url(&self, id: &str) -> Result<String, SyncError> {
        validate_blob_id(id, &[])?;
        self.url(&format!(
            "blobs/{}.bin",
            URL_SAFE_NO_PAD.encode(id.as_bytes())
        ))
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
    fn make_collection(&self) -> Result<(), SyncError> {
        let url = self.url("objects")?;
        let response = self.request("MKCOL", url, Vec::new(), &[])?;
        if response.status == 201 || response.status == 200 || response.status == 405 {
            Ok(())
        } else {
            Err(SyncError::Transport(
                "WebDAV collection creation failed".into(),
            ))
        }
    }
}
impl<H: HttpClient> SyncTransport for WebDavSyncTransport<H> {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        ensure_blob_allowed(&blob)?;
        let url = self.object_url(&blob.object_id)?;
        let body = serde_json::to_vec(&blob).map_err(|_| SyncError::Encryption)?;
        let mut response = self.request(
            "PUT",
            url.clone(),
            etag_headers(self.etag(&url).as_deref()),
            &body,
        )?;
        if response.status == 404 {
            self.make_collection()?;
            response = self.request(
                "PUT",
                url.clone(),
                etag_headers(self.etag(&url).as_deref()),
                &body,
            )?;
        }
        if response.status == 412 {
            return Err(SyncError::Conflict("WebDAV ETag conflict".into()));
        }
        if !(200..=299).contains(&response.status) {
            return Err(SyncError::Transport("WebDAV PUT failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(())
    }
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        let url = self.object_url(object_id)?;
        let response = self.request("GET", url.clone(), Vec::new(), &[])?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status == 412 {
            return Err(SyncError::Conflict("WebDAV ETag conflict".into()));
        }
        if response.status != 200 {
            return Err(SyncError::Transport("WebDAV GET failed".into()));
        }
        self.remember_etag(&url, &response);
        serde_json::from_slice(&response.body)
            .map(Some)
            .map_err(|_| SyncError::Decryption)
    }
    fn list(&self) -> Result<Vec<String>, SyncError> {
        let response = self.request(
            "PROPFIND",
            self.url("objects")?,
            vec![("Depth".into(), "1".into())],
            &[],
        )?;
        if response.status == 404 {
            return Ok(Vec::new());
        }
        if response.status != 207 && response.status != 200 {
            return Err(SyncError::Transport("WebDAV PROPFIND failed".into()));
        }
        Ok(parse_xml_keys(&response.body, "objects/", ".json"))
    }
    fn delete_object(&self, object_id: &str) -> Result<(), SyncError> {
        let url = self.object_url(object_id)?;
        let response = self.request(
            "DELETE",
            url.clone(),
            etag_headers(self.etag(&url).as_deref()),
            &[],
        )?;
        if response.status == 404 || response.status == 204 || response.status == 200 {
            return Ok(());
        }
        if response.status == 412 {
            return Err(SyncError::Conflict("WebDAV ETag conflict".into()));
        }
        Err(SyncError::Transport("WebDAV DELETE failed".into()))
    }
    fn put_blob(&self, blob_id: &str, bytes: &[u8]) -> Result<(), SyncError> {
        validate_blob_id(blob_id, bytes)?;
        let url = self.blob_url(blob_id)?;
        let response = self.request(
            "PUT",
            url.clone(),
            etag_headers(self.etag(&url).as_deref()),
            bytes,
        )?;
        if response.status == 412 {
            return Err(SyncError::Conflict("WebDAV blob ETag conflict".into()));
        }
        if !(200..=299).contains(&response.status) {
            return Err(SyncError::Transport("WebDAV blob PUT failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(())
    }
    fn get_blob(&self, blob_id: &str) -> Result<Option<Vec<u8>>, SyncError> {
        let url = self.blob_url(blob_id)?;
        let response = self.request("GET", url.clone(), Vec::new(), &[])?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status != 200 {
            return Err(SyncError::Transport("WebDAV blob GET failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(Some(response.body))
    }
    fn put_manifest(&self, manifest: &Manifest) -> Result<(), SyncError> {
        crate::model::transfer_key_is_allowed(&manifest.manifest_id)?;
        let url = self.url("manifest.json")?;
        let body = serde_json::to_vec(manifest).map_err(|_| SyncError::Encryption)?;
        let response = self.request(
            "PUT",
            url.clone(),
            etag_headers(self.etag(&url).as_deref()),
            &body,
        )?;
        if response.status == 412 {
            return Err(SyncError::Conflict("WebDAV manifest ETag conflict".into()));
        }
        if !(200..=299).contains(&response.status) {
            return Err(SyncError::Transport("WebDAV manifest PUT failed".into()));
        }
        self.remember_etag(&url, &response);
        Ok(())
    }
    fn get_manifest(&self) -> Result<Option<Manifest>, SyncError> {
        let response = self.request("GET", self.url("manifest.json")?, Vec::new(), &[])?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status != 200 {
            return Err(SyncError::Transport("WebDAV manifest GET failed".into()));
        }
        serde_json::from_slice(&response.body)
            .map(Some)
            .map_err(|_| SyncError::Decryption)
    }
}

pub(crate) fn parse_xml_keys(body: &[u8], prefix: &str, suffix: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut keys = Vec::new();
    for marker in ["<href>", "<Key>"] {
        for part in text.split(marker).skip(1) {
            if let Some(value) = part.split(['<', '&']).next() {
                let value = value.trim_start_matches('/');
                let value = value.split(prefix).last().unwrap_or(value);
                if let Some(key) = value.strip_suffix(suffix)
                    && let Some(id) = decode_object_key(key)
                {
                    keys.push(id);
                }
            }
        }
    }
    unique_sorted(keys)
}
