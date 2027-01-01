use crate::git_transport::GitSyncTransport;
use crate::s3_transport::canonical_uri;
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
fn s3_list_signs_the_exact_trailing_slash_and_nonstandard_hosts() {
    let client = MockHttp::default();
    client.push(HttpResponse::new(
        200,
        b"<Key>objects/c2FtcGxl.json</Key>".to_vec(),
    ));
    let transport = S3SyncTransport::new(
        client.clone(),
        "https://minio.example:9000",
        "bucket",
        "us-east-1",
        "AKID",
        "secret",
    )
    .unwrap();
    transport.set_timestamp("20150830T123600Z").unwrap();
    assert_eq!(transport.list().unwrap(), vec!["sample"]);
    let request = client.requests().pop().unwrap();
    assert!(
        request.1.split('?').next().unwrap().ends_with("/bucket/"),
        "{}",
        request.1
    );
    assert_eq!(canonical_uri(&request.1).unwrap(), "/bucket/");
    assert!(
        request
            .2
            .iter()
            .any(|(key, value)| key == "host" && value == "minio.example:9000")
    );

    let virtual_client = MockHttp::default();
    virtual_client.push(HttpResponse::new(200, []));
    let virtual_transport = S3SyncTransport::new(
        virtual_client.clone(),
        "https://minio.example:9000",
        "bucket",
        "us-east-1",
        "AKID",
        "secret",
    )
    .unwrap()
    .with_addressing_style(crate::S3AddressingStyle::VirtualHost)
    .unwrap();
    let object = SyncObject::new("host", SyncObjectKind::Workflow, json!({"x": 1}), 1, "a");
    virtual_transport
        .put(engine_blob(&SyncEngine::new("a", [7; 32]), &object))
        .unwrap();
    let request = virtual_client.requests().pop().unwrap();
    assert!(request.1.starts_with("https://bucket.minio.example:9000/"));
    assert!(
        request
            .2
            .iter()
            .any(|(key, value)| key == "host" && value == "bucket.minio.example:9000")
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

#[test]
fn git_rejects_unsafe_repository_targets() {
    let work = tempfile::tempdir().unwrap();
    for repository in [
        "git@127.0.0.1:repo.git",
        "ext::sh -c id",
        "\\\\attacker\\share\\repo",
        "//attacker/share/repo",
        "ssh://example.com/repo.git",
        "http://example.com/repo.git",
    ] {
        assert!(
            GitSyncTransport::new(work.path().join(repository.len().to_string()), repository)
                .is_err(),
            "{repository}"
        );
    }
}

#[cfg(unix)]
#[test]
fn failed_git_push_rolls_back_and_offline_flush_recovers_after_remote_advance() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let bare = root.path().join("remote.git");
    assert!(
        Command::new("git")
            .args(["init", "--bare", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let first = GitSyncTransport::new(root.path().join("first"), bare.to_string_lossy()).unwrap();
    let second = GitSyncTransport::new(root.path().join("second"), bare.to_string_lossy()).unwrap();
    let engine = SyncEngine::new("a", [7; 32]);
    let base = SyncObject::new("base", SyncObjectKind::Workflow, json!({"x": 1}), 1, "a");
    engine.put(&first, &base).unwrap();

    let hook = bare.join("hooks/pre-receive");
    fs::write(&hook, b"#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let left = SyncObject::new("left", SyncObjectKind::Workflow, json!({"x": 2}), 1, "a");
    assert!(engine.put(&first, &left).is_err());
    assert_eq!(engine.offline_queue().unwrap().len(), 1);
    assert!(first.get("left").unwrap().is_none());

    fs::remove_file(hook).unwrap();
    let other = SyncObject::new("other", SyncObjectKind::Workflow, json!({"x": 3}), 1, "b");
    let other_engine = SyncEngine::new("b", [7; 32]);
    other_engine.put(&second, &other).unwrap();
    assert_eq!(engine.flush_offline(&first).unwrap(), 1);
    assert!(first.get("left").unwrap().is_some());
}

fn engine_blob(engine: &SyncEngine, object: &SyncObject) -> EncryptedBlob {
    engine.encrypt_object(object).unwrap()
}
