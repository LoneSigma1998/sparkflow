use crate::model::{
    DeviceKeyEnvelope, EncryptedBlob, ObjectFormat, SCHEMA_VERSION, SyncError, SyncObject,
    SyncObjectKind, VersionVector,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const RECOVERY_SALT_LEN: usize = 16;
const ENVELOPE_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const CLIPBOARD_CONTEXT: &[u8] = b"sparkflow/clipboard-subkey/v1";
const DEVICE_CONTEXT: &[u8] = b"sparkflow/device-key-envelope/v1";
const SYNC_KEY_ID_CONTEXT: &[u8] = b"sparkflow/sync-key-id/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryKey {
    pub salt: [u8; RECOVERY_SALT_LEN],
    pub key: [u8; 32],
}

pub fn derive_recovery_key(secret: &[u8], salt: &[u8]) -> Result<[u8; 32], SyncError> {
    if salt.len() < 8 {
        return Err(SyncError::InvalidObject(
            "recovery salt must be at least 8 bytes".into(),
        ));
    }
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| SyncError::Encryption)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(secret, salt, &mut key)
        .map_err(|_| SyncError::Encryption)?;
    Ok(key)
}
pub fn generate_recovery_key(secret: &[u8]) -> Result<RecoveryKey, SyncError> {
    let mut salt = [0u8; RECOVERY_SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| SyncError::Encryption)?;
    Ok(RecoveryKey {
        key: derive_recovery_key(secret, &salt)?,
        salt,
    })
}

fn hkdf_subkey(master: &[u8; 32], context: &[u8]) -> Result<[u8; 32], SyncError> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut out = [0u8; 32];
    hk.expand(context, &mut out)
        .map_err(|_| SyncError::Encryption)?;
    Ok(out)
}
fn random_nonce() -> Result<[u8; NONCE_LEN], SyncError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| SyncError::Encryption)?;
    Ok(nonce)
}
fn random_envelope_salt() -> Result<[u8; ENVELOPE_SALT_LEN], SyncError> {
    let mut salt = [0u8; ENVELOPE_SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| SyncError::Encryption)?;
    Ok(salt)
}
fn derive_sync_key_id(device_key: &[u8; 32]) -> String {
    let derived = hkdf_subkey(device_key, SYNC_KEY_ID_CONTEXT)
        .expect("HKDF-SHA256 must support a 32-byte output");
    derived[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn hkdf_subkey_with_salt(
    master: &[u8; 32],
    salt: &[u8],
    context: &[u8],
) -> Result<[u8; 32], SyncError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut out = [0u8; 32];
    hk.expand(context, &mut out)
        .map_err(|_| SyncError::Encryption)?;
    Ok(out)
}
fn length_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}
fn kind_bytes(kind: &SyncObjectKind) -> &'static [u8] {
    match kind {
        SyncObjectKind::Workflow => b"workflow",
        SyncObjectKind::WorkflowLayout => b"workflow_layout",
        SyncObjectKind::Snippet => b"snippet",
        SyncObjectKind::UiTheme => b"ui_theme",
        SyncObjectKind::Settings => b"settings",
        SyncObjectKind::ClipboardEntry => b"clipboard_entry",
    }
}
fn format_bytes(format: &ObjectFormat) -> &'static [u8] {
    match format {
        ObjectFormat::Json => b"json",
        ObjectFormat::Toml => b"toml",
    }
}
pub(crate) fn build_aad(
    object_id: &str,
    kind: &SyncObjectKind,
    format: &ObjectFormat,
    vv: &VersionVector,
    key_id: &str,
    algorithm: &str,
) -> Result<Vec<u8>, SyncError> {
    let vector = serde_json::to_vec(vv).map_err(|_| SyncError::Encryption)?;
    let mut aad = Vec::new();
    aad.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    length_field(&mut aad, object_id.as_bytes());
    length_field(&mut aad, kind_bytes(kind));
    length_field(&mut aad, format_bytes(format));
    length_field(&mut aad, &vector);
    length_field(&mut aad, key_id.as_bytes());
    length_field(&mut aad, algorithm.as_bytes());
    Ok(aad)
}
fn aad_hash(aad: &[u8]) -> String {
    format!("{:x}", Sha256::digest(aad))
}

#[derive(Clone)]
pub struct SyncEngine {
    pub(crate) device_id: String,
    pub(crate) device_key: [u8; 32],
    pub(crate) key_id: String,
    pub(crate) clipboard_enabled: bool,
    pub(crate) state: Arc<Mutex<crate::engine::EngineState>>,
}
impl SyncEngine {
    pub fn new(device_id: impl Into<String>, device_key: [u8; 32]) -> Self {
        let device_id = device_id.into();
        Self {
            key_id: derive_sync_key_id(&device_key),
            device_id,
            device_key,
            clipboard_enabled: false,
            state: Arc::new(Mutex::new(crate::engine::EngineState::default())),
        }
    }
    pub fn new_with_queue_capacity(
        device_id: impl Into<String>,
        device_key: [u8; 32],
        capacity: usize,
    ) -> Self {
        let engine = Self::new(device_id, device_key);
        if let Ok(mut state) = engine.state.lock() {
            state.offline_queue = crate::engine::OfflineQueue::new(capacity);
        }
        engine
    }
    pub fn from_recovery_secret(
        device_id: impl Into<String>,
        secret: &[u8],
    ) -> Result<Self, SyncError> {
        Ok(Self::new(device_id, generate_recovery_key(secret)?.key))
    }
    pub fn from_recovery_secret_with_salt(
        device_id: impl Into<String>,
        secret: &[u8],
        salt: &[u8],
    ) -> Result<Self, SyncError> {
        Ok(Self::new(device_id, derive_recovery_key(secret, salt)?))
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn clipboard_enabled(&self) -> bool {
        self.clipboard_enabled
    }
    pub fn enable_clipboard_sync(&mut self, enabled: bool) {
        self.clipboard_enabled = enabled;
    }
    fn object_key(&self, kind: &SyncObjectKind) -> Result<[u8; 32], SyncError> {
        if kind.is_clipboard() {
            if !self.clipboard_enabled {
                return Err(SyncError::ClipboardDisabled);
            }
            hkdf_subkey(&self.device_key, CLIPBOARD_CONTEXT)
        } else {
            Ok(self.device_key)
        }
    }

    pub fn encrypt_object(&self, object: &SyncObject) -> Result<EncryptedBlob, SyncError> {
        object.validate(self.clipboard_enabled)?;
        let algorithm = "xchacha20poly1305";
        let aad = build_aad(
            &object.id,
            &object.kind,
            &object.format,
            &object.version_vector,
            &self.key_id,
            algorithm,
        )?;
        let nonce = random_nonce()?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&self.object_key(&object.kind)?));
        let plaintext = serde_json::to_vec(object).map_err(|_| SyncError::Encryption)?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SyncError::Encryption)?;
        Ok(EncryptedBlob {
            schema_version: SCHEMA_VERSION,
            object_id: object.id.clone(),
            object_type: object.kind.clone(),
            format: object.format.clone(),
            version_vector: object.version_vector.clone(),
            key_id: self.key_id.clone(),
            algorithm: algorithm.into(),
            nonce_b64: STANDARD.encode(nonce),
            ciphertext_b64: STANDARD.encode(ciphertext),
            aad_sha256: aad_hash(&aad),
        })
    }
    pub fn decrypt_object(&self, blob: &EncryptedBlob) -> Result<SyncObject, SyncError> {
        if blob.schema_version != SCHEMA_VERSION
            || blob.algorithm != "xchacha20poly1305"
            || blob.key_id != self.key_id
        {
            return Err(SyncError::Decryption);
        }
        let nonce = STANDARD
            .decode(&blob.nonce_b64)
            .map_err(|_| SyncError::Decryption)?;
        if nonce.len() != NONCE_LEN {
            return Err(SyncError::Decryption);
        }
        let aad = build_aad(
            &blob.object_id,
            &blob.object_type,
            &blob.format,
            &blob.version_vector,
            &blob.key_id,
            &blob.algorithm,
        )?;
        if aad_hash(&aad) != blob.aad_sha256 {
            return Err(SyncError::Decryption);
        }
        let ciphertext = STANDARD
            .decode(&blob.ciphertext_b64)
            .map_err(|_| SyncError::Decryption)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&self.object_key(&blob.object_type)?));
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SyncError::Decryption)?;
        let object: SyncObject =
            serde_json::from_slice(&plain).map_err(|_| SyncError::Decryption)?;
        if object.id != blob.object_id
            || object.kind != blob.object_type
            || object.format != blob.format
            || object.version_vector != blob.version_vector
        {
            return Err(SyncError::Decryption);
        }
        object.validate(self.clipboard_enabled)?;
        Ok(object)
    }
}

impl DeviceKeyEnvelope {
    pub fn seal(
        device_id: impl Into<String>,
        device_key: &[u8; 32],
        wrapping_key: &[u8; 32],
    ) -> Result<Self, SyncError> {
        let id = device_id.into();
        let salt = random_envelope_salt()?;
        let nonce = random_nonce()?;
        let wrap = hkdf_subkey_with_salt(wrapping_key, &salt, DEVICE_CONTEXT)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&wrap));
        let wrapped = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: device_key,
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| SyncError::Encryption)?;
        Ok(Self {
            device_id: id,
            key_id: "device-key".into(),
            salt_b64: STANDARD.encode(salt),
            nonce_b64: STANDARD.encode(nonce),
            wrapped_key_b64: STANDARD.encode(wrapped),
        })
    }
    pub fn seal_for_device(
        device_id: impl Into<String>,
        device_key: &[u8; 32],
        wrapping_key: &[u8; 32],
    ) -> Result<Self, SyncError> {
        Self::seal(device_id, device_key, wrapping_key)
    }
    pub fn open(&self, wrapping_key: &[u8; 32]) -> Result<[u8; 32], SyncError> {
        let salt = STANDARD
            .decode(&self.salt_b64)
            .map_err(|_| SyncError::Decryption)?;
        if salt.len() != ENVELOPE_SALT_LEN {
            return Err(SyncError::Decryption);
        }
        let nonce = STANDARD
            .decode(&self.nonce_b64)
            .map_err(|_| SyncError::Decryption)?;
        if nonce.len() != NONCE_LEN {
            return Err(SyncError::Decryption);
        }
        let wrapped = STANDARD
            .decode(&self.wrapped_key_b64)
            .map_err(|_| SyncError::Decryption)?;
        let wrap = hkdf_subkey_with_salt(wrapping_key, &salt, DEVICE_CONTEXT)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&wrap));
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &wrapped,
                    aad: self.device_id.as_bytes(),
                },
            )
            .map_err(|_| SyncError::Decryption)?;
        if plain.len() != 32 {
            return Err(SyncError::Decryption);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&plain);
        Ok(key)
    }
}
