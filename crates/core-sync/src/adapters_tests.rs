use crate::git_transport::GitSyncTransport;
use crate::{
    EncryptedBlob, HttpClient, HttpResponse, S3SyncTransport, SyncEngine, SyncError, SyncObject,
    SyncObjectKind, SyncTransport, WebDavSyncTransport,
};
use serde_json::json;
use std::{
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

type RequestRecord = (String, String, Vec<(String, String)>, Vec<u8>);

#[derive(Clone, Default)]
struct MockHttp {
    responses: Arc<Mutex<Vec<HttpResponse>>>,
    requests: Arc<Mutex<Vec<RequestRecord>>>,
}
impl MockHttp {
    fn push(&self, response: HttpResponse) {
        self.responses.lock().unwrap().push(response);
    }
    fn requests(&self) -> Vec<RequestRecord> {
        self.requests.lock().unwrap().clone()
    }
}
impl HttpClient for MockHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        _timeout: Duration,
    ) -> Result<HttpResponse, SyncError> {
        self.requests.lock().unwrap().push((
            method.into(),
            url.into(),
            headers.to_vec(),
            body.to_vec(),
        ));
        Ok(self
            .responses
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| HttpResponse::new(500, [])))
    }
}

#[test]
fn webdav_uses_put_get_and_surfaces_etag_conflict() {
    let client = MockHttp::default();
    let engine = SyncEngine::new("a", [7; 32]);
    let object = SyncObject::new("webdav", SyncObjectKind::Workflow, json!({"x": 1}), 1, "a");
    client.push(HttpResponse::new(201, []).with_header("etag", "one"));
    let transport =
        WebDavSyncTransport::new(client.clone(), "https://sync.example.com/root").unwrap();
    transport
        .put(engine.encrypt_object(&object).unwrap())
        .unwrap();
    client.push(HttpResponse::new(412, []));
    assert!(matches!(
        transport.put(engine.encrypt_object(&object).unwrap()),
        Err(SyncError::Conflict(_))
    ));
    assert_eq!(
        client.requests().first().map(|request| request.0.as_str()),
        Some("PUT")
    );
}

#[test]
fn s3_request_has_sigv4_authorization_and_fixed_timestamp() {
    let client = MockHttp::default();
    client.push(HttpResponse::new(200, []));
    let transport = S3SyncTransport::new(
        client.clone(),
        "https://s3.example.com",
        "bucket",
        "us-east-1",
        "AKID",
        "secret",
    )
    .unwrap();
    transport.set_timestamp("20150830T123600Z").unwrap();
    let object = SyncObject::new("s3", SyncObjectKind::Workflow, json!({"x": 1}), 1, "a");
    transport
        .put(engine_blob(&SyncEngine::new("a", [7; 32]), &object))
        .unwrap();
    let request = client.requests().pop().unwrap();
    assert!(
        request
            .2
            .iter()
            .any(|(key, value)| key == "Authorization" && value.starts_with("AWS4-HMAC-SHA256"))
    );
    assert!(
        request
            .1
            .starts_with("https://s3.example.com/bucket/objects/")
    );
}

#[test]
fn git_bare_repository_round_trip_is_object_level() {
    let root = tempfile::tempdir().unwrap();
    let bare = root.path().join("remote.git");
    let status = Command::new("git")
        .args(["init", "--bare", bare.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    let first = GitSyncTransport::new(root.path().join("one"), bare.to_string_lossy()).unwrap();
    let second = GitSyncTransport::new(root.path().join("two"), bare.to_string_lossy()).unwrap();
    let engine = SyncEngine::new("a", [7; 32]);
    let object = SyncObject::new("git", SyncObjectKind::Workflow, json!({"x": 1}), 1, "a");
    first.put(engine.encrypt_object(&object).unwrap()).unwrap();
    let downloaded = second.get("git").unwrap().unwrap();
    assert_eq!(engine.decrypt_object(&downloaded).unwrap(), object);
    assert!(second.list().unwrap().contains(&"git".to_owned()));
}

fn engine_blob(engine: &SyncEngine, object: &SyncObject) -> EncryptedBlob {
    engine.encrypt_object(object).unwrap()
}
