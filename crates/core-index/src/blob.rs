use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobKind {
    Original,
    Thumbnail,
}
impl BlobKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Thumbnail => "thumbnail",
        }
    }
    fn tag(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Thumbnail => "thumbnail",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobRef {
    pub id: String,
    pub kind: BlobKind,
    pub expires_at: Option<u64>,
}
#[derive(Debug, Error)]
pub enum BlobError {
    #[error("invalid blob identifier")]
    InvalidIdentifier,
    #[error("blob has expired")]
    Expired,
    #[error("blob not found")]
    NotFound,
    #[error("blob encryption failed")]
    Encryption,
    #[error("blob I/O: {0}")]
    Io(#[from] std::io::Error),
}
/// External authenticated encrypted blob storage. SQLite only stores BlobRef.
/// The key is held in a zeroizing allocation and every ciphertext is bound to
/// both its namespace and logical identifier with associated authenticated data.
pub struct BlobStore {
    root: PathBuf,
    _key: Zeroizing<[u8; 32]>,
    cipher: XChaCha20Poly1305,
}
impl BlobStore {
    pub fn new(root: impl AsRef<Path>, key: [u8; 32]) -> Result<Self, BlobError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join(BlobKind::Original.directory()))?;
        fs::create_dir_all(root.join(BlobKind::Thumbnail.directory()))?;
        let key = Zeroizing::new(key);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key));
        Ok(Self {
            root,
            _key: key,
            cipher,
        })
    }
    fn validate_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    }
    fn path(&self, kind: BlobKind, id: &str) -> Result<PathBuf, BlobError> {
        if !Self::validate_id(id) {
            return Err(BlobError::InvalidIdentifier);
        }
        let base = self.root.join(kind.directory());
        let path = base.join(format!("{id}.blob"));
        if path.parent() != Some(base.as_path()) {
            return Err(BlobError::InvalidIdentifier);
        }
        Ok(path)
    }
    fn aad(kind: BlobKind, id: &str) -> Vec<u8> {
        format!("sparkflow.blob.v1\0{}\0{id}", kind.tag()).into_bytes()
    }
    fn random_temp_path(path: &Path, id: &str) -> Result<PathBuf, BlobError> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| BlobError::Encryption)?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(path.with_file_name(format!(".{id}.{suffix}.tmp")))
    }
    pub fn put(
        &self,
        kind: BlobKind,
        id: &str,
        plaintext: &[u8],
        ttl: Option<Duration>,
    ) -> Result<BlobRef, BlobError> {
        let path = self.path(kind, id)?;
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes).map_err(|_| BlobError::Encryption)?;
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &Self::aad(kind, id),
                },
            )
            .map_err(|_| BlobError::Encryption)?;
        let mut encoded = nonce_bytes.to_vec();
        encoded.extend_from_slice(&ciphertext);
        let temp = Self::random_temp_path(&path, id)?;
        let write_result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            fs::rename(&temp, &path)?;
            Ok::<(), std::io::Error>(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_result?;
        let expires_at = ttl.map(|duration| now().saturating_add(duration.as_secs()));
        Ok(BlobRef {
            id: id.to_string(),
            kind,
            expires_at,
        })
    }
    pub fn get(&self, reference: &BlobRef) -> Result<Vec<u8>, BlobError> {
        if reference.expires_at.is_some_and(|expiry| expiry <= now()) {
            let _ = self.destroy(reference);
            return Err(BlobError::Expired);
        }
        let path = self.path(reference.kind, &reference.id)?;
        let encoded = fs::read(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                BlobError::NotFound
            } else {
                BlobError::Io(error)
            }
        })?;
        if encoded.len() < 24 {
            return Err(BlobError::Encryption);
        }
        self.cipher
            .decrypt(
                XNonce::from_slice(&encoded[..24]),
                Payload {
                    msg: &encoded[24..],
                    aad: &Self::aad(reference.kind, &reference.id),
                },
            )
            .map_err(|_| BlobError::Encryption)
    }
    pub fn destroy(&self, reference: &BlobRef) -> Result<(), BlobError> {
        let path = self.path(reference.kind, &reference.id)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
    pub fn cleanup_expired<'a>(
        &self,
        references: impl IntoIterator<Item = &'a BlobRef>,
        at: SystemTime,
    ) -> Result<usize, BlobError> {
        let stamp = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut removed = 0;
        for reference in references {
            if reference.expires_at.is_some_and(|expiry| expiry <= stamp) {
                self.destroy(reference)?;
                removed += 1;
            }
        }
        Ok(removed)
    }
    pub fn digest(plaintext: &[u8]) -> [u8; 32] {
        Sha256::digest(plaintext).into()
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn encrypts_original_and_thumbnail_with_24_byte_nonce() {
        let dir = tempdir().unwrap();
        let store = BlobStore::new(dir.path(), [7; 32]).unwrap();
        let original = store
            .put(BlobKind::Original, "item", b"secret", None)
            .unwrap();
        let thumbnail = store
            .put(BlobKind::Thumbnail, "item", b"small", None)
            .unwrap();
        assert_eq!(store.get(&original).unwrap(), b"secret");
        assert_eq!(store.get(&thumbnail).unwrap(), b"small");
        let encoded = fs::read(dir.path().join("original/item.blob")).unwrap();
        assert!(encoded.len() > 24);
        assert_ne!(&encoded[..24], &[0; 24]);
    }
    #[test]
    fn aad_binds_kind_and_identifier() {
        let dir = tempdir().unwrap();
        let store = BlobStore::new(dir.path(), [7; 32]).unwrap();
        let reference = store
            .put(BlobKind::Original, "item", b"secret", None)
            .unwrap();
        let renamed = BlobRef {
            id: "other".into(),
            ..reference.clone()
        };
        fs::copy(
            dir.path().join("original/item.blob"),
            dir.path().join("original/other.blob"),
        )
        .unwrap();
        assert!(matches!(store.get(&renamed), Err(BlobError::Encryption)));
    }
    #[test]
    fn rejects_path_traversal_and_expires() {
        let dir = tempdir().unwrap();
        let store = BlobStore::new(dir.path(), [1; 32]).unwrap();
        assert!(matches!(
            store.put(BlobKind::Original, "../escape", b"x", None),
            Err(BlobError::InvalidIdentifier)
        ));
        let reference = store
            .put(
                BlobKind::Original,
                "short",
                b"x",
                Some(Duration::from_secs(0)),
            )
            .unwrap();
        assert!(matches!(store.get(&reference), Err(BlobError::Expired)));
    }
}
