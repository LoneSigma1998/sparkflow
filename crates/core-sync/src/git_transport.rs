use crate::model::{EncryptedBlob, Manifest, SyncError};
use crate::policy::RemoteEndpointPolicy;
use crate::transport::{
    SyncTransport, decode_object_key, ensure_blob_allowed, unique_sorted, validate_blob_id,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone)]
pub struct GitSyncTransport {
    work_dir: PathBuf,
    repository: String,
    branch: String,
    remote: String,
}

impl GitSyncTransport {
    pub fn new(
        work_dir: impl Into<PathBuf>,
        repository: impl Into<String>,
    ) -> Result<Self, SyncError> {
        Self::with_options(work_dir, repository, "main", "origin")
    }

    pub fn with_options(
        work_dir: impl Into<PathBuf>,
        repository: impl Into<String>,
        branch: impl Into<String>,
        remote: impl Into<String>,
    ) -> Result<Self, SyncError> {
        let branch = branch.into();
        let remote = remote.into();
        validate_git_name(&branch, "branch")?;
        validate_git_name(&remote, "remote")?;
        let repository = repository.into();
        if !valid_git_repository(&repository) {
            return Err(SyncError::EndpointRejected("invalid git repository".into()));
        }
        if repository.starts_with("https://") {
            RemoteEndpointPolicy::validate(&repository)?;
        }
        Ok(Self {
            work_dir: work_dir.into(),
            repository,
            branch,
            remote,
        })
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }
    pub fn remote(&self) -> &str {
        &self.remote
    }

    fn prepare(&self) -> Result<(), SyncError> {
        fs::create_dir_all(&self.work_dir)
            .map_err(|_| SyncError::Transport("git worktree unavailable".into()))?;
        if !self.work_dir.join(".git").exists() {
            run_git(&self.work_dir, ["init"])?;
            run_git(
                &self.work_dir,
                ["config", "user.email", "sparkflow-sync@localhost"],
            )?;
            run_git(&self.work_dir, ["config", "user.name", "Sparkflow Sync"])?;
        }
        if run_git(
            &self.work_dir,
            [
                "rev-parse",
                "--verify",
                format!("refs/heads/{}", self.branch).as_str(),
            ],
        )
        .is_err()
        {
            run_git(&self.work_dir, ["checkout", "-B", self.branch.as_str()])?;
        }
        if run_git(&self.work_dir, ["remote", "get-url", self.remote.as_str()]).is_err() {
            run_git(
                &self.work_dir,
                [
                    "remote",
                    "add",
                    self.remote.as_str(),
                    "--",
                    self.repository.as_str(),
                ],
            )?;
        }
        Ok(())
    }

    fn pull(&self) -> Result<(), SyncError> {
        self.prepare()?;
        let local_has_commit = run_git(&self.work_dir, ["rev-parse", "--verify", "HEAD"]).is_ok();
        let remote_branch = run_git_status(
            &self.work_dir,
            [
                "ls-remote",
                "--exit-code",
                self.remote.as_str(),
                format!("refs/heads/{}", self.branch).as_str(),
            ],
        )?;
        if remote_branch == 2 {
            if local_has_commit {
                return Err(SyncError::Transport("git remote branch is empty".into()));
            }
            return Ok(());
        }
        if remote_branch != 0 {
            return Err(SyncError::Transport("git remote lookup failed".into()));
        }
        run_git(
            &self.work_dir,
            ["fetch", self.remote.as_str(), self.branch.as_str()],
        )?;
        let local_exists = run_git(
            &self.work_dir,
            [
                "rev-parse",
                "--verify",
                format!("refs/heads/{}", self.branch).as_str(),
            ],
        )
        .is_ok();
        if local_exists {
            run_git(
                &self.work_dir,
                [
                    "merge",
                    "--ff-only",
                    format!("{}/{}", self.remote, self.branch).as_str(),
                ],
            )?;
        } else {
            run_git(
                &self.work_dir,
                [
                    "checkout",
                    "-B",
                    self.branch.as_str(),
                    format!("{}/{}", self.remote, self.branch).as_str(),
                ],
            )?;
        }
        Ok(())
    }

    fn object_path(&self, object_id: &str) -> Result<PathBuf, SyncError> {
        crate::model::transfer_key_is_allowed(object_id)?;
        Ok(self.work_dir.join("objects").join(format!(
            "{}.json",
            URL_SAFE_NO_PAD.encode(object_id.as_bytes())
        )))
    }
    fn blob_path(&self, blob_id: &str) -> Result<PathBuf, SyncError> {
        validate_blob_id(blob_id, &[])?;
        Ok(self.work_dir.join("blobs").join(format!(
            "{}.bin",
            URL_SAFE_NO_PAD.encode(blob_id.as_bytes())
        )))
    }
    fn commit_and_push(&self, relative: &str, previous: Option<Vec<u8>>) -> Result<(), SyncError> {
        let previous_head = git_head(&self.work_dir);
        run_git(&self.work_dir, ["add", "--", relative])?;
        if run_git(&self.work_dir, ["diff", "--cached", "--quiet"]).is_ok() {
            return Ok(());
        }
        run_git(&self.work_dir, ["commit", "-m", "sparkflow sync object"])?;
        let pushed = run_git(
            &self.work_dir,
            [
                "push",
                self.remote.as_str(),
                format!("{}:{}", self.branch, self.branch).as_str(),
            ],
        );
        if pushed.is_ok() {
            return Ok(());
        }
        rollback_commit(
            &self.work_dir,
            &self.branch,
            relative,
            previous_head.as_deref(),
            previous,
        )?;
        Err(SyncError::Transport("git push failed".into()))
    }
    fn read_local(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        let path = self.object_path(object_id)?;
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| SyncError::Decryption),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SyncError::Transport("git object read failed".into())),
        }
    }
}

impl SyncTransport for GitSyncTransport {
    fn put(&self, blob: EncryptedBlob) -> Result<(), SyncError> {
        ensure_blob_allowed(&blob)?;
        self.pull()?;
        if let Some(old) = self.read_local(&blob.object_id)? {
            if old.version_vector == blob.version_vector
                || old.version_vector.dominates(&blob.version_vector)
            {
                return Ok(());
            }
            if old.version_vector.concurrent(&blob.version_vector) {
                return Err(SyncError::Conflict("concurrent git object write".into()));
            }
        }
        let path = self.object_path(&blob.object_id)?;
        let previous = fs::read(&path).ok();
        fs::create_dir_all(path.parent().unwrap_or(Path::new(".")))
            .map_err(|_| SyncError::Transport("git object directory unavailable".into()))?;
        fs::write(
            &path,
            serde_json::to_vec(&blob).map_err(|_| SyncError::Encryption)?,
        )
        .map_err(|_| SyncError::Transport("git object write failed".into()))?;
        self.commit_and_push(
            &format!(
                "objects/{}.json",
                URL_SAFE_NO_PAD.encode(blob.object_id.as_bytes())
            ),
            previous,
        )
    }
    fn get(&self, object_id: &str) -> Result<Option<EncryptedBlob>, SyncError> {
        self.pull()?;
        self.read_local(object_id)
    }
    fn list(&self) -> Result<Vec<String>, SyncError> {
        self.pull()?;
        let dir = self.work_dir.join("objects");
        let mut ids = Vec::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(key) = name.strip_suffix(".json")
                    && let Some(id) = decode_object_key(key)
                {
                    ids.push(id);
                }
            }
        }
        Ok(unique_sorted(ids))
    }
    fn delete_object(&self, object_id: &str) -> Result<(), SyncError> {
        self.pull()?;
        let path = self.object_path(object_id)?;
        let previous = fs::read(&path).ok();
        match fs::remove_file(&path) {
            Ok(()) => self.commit_and_push(
                &format!(
                    "objects/{}.json",
                    URL_SAFE_NO_PAD.encode(object_id.as_bytes())
                ),
                previous,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SyncError::Transport("git object delete failed".into())),
        }
    }
    fn put_blob(&self, blob_id: &str, bytes: &[u8]) -> Result<(), SyncError> {
        validate_blob_id(blob_id, bytes)?;
        self.pull()?;
        let path = self.blob_path(blob_id)?;
        let previous = fs::read(&path).ok();
        fs::create_dir_all(path.parent().unwrap_or(Path::new(".")))
            .map_err(|_| SyncError::Transport("git blob directory unavailable".into()))?;
        fs::write(&path, bytes)
            .map_err(|_| SyncError::Transport("git blob write failed".into()))?;
        self.commit_and_push(
            &format!("blobs/{}.bin", URL_SAFE_NO_PAD.encode(blob_id.as_bytes())),
            previous,
        )
    }
    fn get_blob(&self, blob_id: &str) -> Result<Option<Vec<u8>>, SyncError> {
        validate_blob_id(blob_id, &[])?;
        self.pull()?;
        match fs::read(self.blob_path(blob_id)?) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SyncError::Transport("git blob read failed".into())),
        }
    }
    fn put_manifest(&self, manifest: &Manifest) -> Result<(), SyncError> {
        crate::model::transfer_key_is_allowed(&manifest.manifest_id)?;
        self.pull()?;
        let path = self.work_dir.join("manifest.json");
        let previous = fs::read(&path).ok();
        fs::write(
            &path,
            serde_json::to_vec(manifest).map_err(|_| SyncError::Encryption)?,
        )
        .map_err(|_| SyncError::Transport("git manifest write failed".into()))?;
        self.commit_and_push("manifest.json", previous)
    }
    fn get_manifest(&self) -> Result<Option<Manifest>, SyncError> {
        self.pull()?;
        match fs::read(self.work_dir.join("manifest.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| SyncError::Decryption),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SyncError::Transport("git manifest read failed".into())),
        }
    }
}

fn validate_git_name(value: &str, kind: &str) -> Result<(), SyncError> {
    if value.is_empty()
        || value.starts_with('-')
        || value.contains("..")
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
    {
        return Err(SyncError::InvalidObject(format!("invalid git {kind}")));
    }
    Ok(())
}
fn valid_git_repository(repository: &str) -> bool {
    if repository.is_empty()
        || repository.starts_with('-')
        || repository.starts_with("\\\\")
        || repository.starts_with("//")
        || repository.starts_with("ext::")
    {
        return false;
    }
    if Path::new(repository).is_dir() {
        return true;
    }
    if repository.starts_with("https://") {
        return true;
    }
    false
}
fn run_git<const N: usize>(work_dir: &Path, args: [&str; N]) -> Result<(), SyncError> {
    if run_git_status(work_dir, args)? == 0 {
        Ok(())
    } else {
        Err(SyncError::Transport("git command failed".into()))
    }
}
fn run_git_status<const N: usize>(work_dir: &Path, args: [&str; N]) -> Result<i32, SyncError> {
    let output = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .current_dir(work_dir)
        .output()
        .map_err(|_| SyncError::Transport("git command failed".into()))?;
    Ok(output.status.code().unwrap_or(128))
}
fn git_head(work_dir: &Path) -> Option<String> {
    let output = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "protocol.file.allow=always",
            "rev-parse",
            "--verify",
            "HEAD",
        ])
        .current_dir(work_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .map(|head| head.trim().to_owned())
}
fn rollback_commit(
    work_dir: &Path,
    branch: &str,
    relative: &str,
    previous_head: Option<&str>,
    previous: Option<Vec<u8>>,
) -> Result<(), SyncError> {
    if let Some(head) = previous_head {
        run_git(work_dir, ["reset", "--hard", head])?;
    } else {
        run_git(
            work_dir,
            ["update-ref", "-d", format!("refs/heads/{branch}").as_str()],
        )?;
        let _ = run_git(work_dir, ["read-tree", "--empty"]);
    }
    let path = work_dir.join(relative);
    if let Some(bytes) = previous {
        fs::write(path, bytes).map_err(|_| SyncError::Transport("git rollback failed".into()))
    } else {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SyncError::Transport("git rollback failed".into())),
        }
    }
}
