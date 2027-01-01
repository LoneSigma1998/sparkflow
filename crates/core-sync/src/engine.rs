use crate::model::{SyncError, SyncObject, SyncObjectKind, VersionVector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

pub const DEFAULT_OFFLINE_QUEUE_CAPACITY: usize = 1024;
pub const MAX_CONFLICT_RECORDS: usize = 4096;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QueuedUpload {
    pub blob: crate::model::EncryptedBlob,
    pub queued_at_ms: u64,
    pub attempts: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OfflineQueue {
    entries: VecDeque<QueuedUpload>,
    capacity: usize,
}
impl OfflineQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn entries(&self) -> impl Iterator<Item = &QueuedUpload> {
        self.entries.iter()
    }
    pub fn enqueue(
        &mut self,
        blob: crate::model::EncryptedBlob,
        queued_at_ms: u64,
    ) -> Result<(), SyncError> {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|entry| entry.blob.object_id == blob.object_id)
        {
            if existing.blob.version_vector.dominates(&blob.version_vector) {
                return Ok(());
            }
            existing.blob = blob;
            existing.queued_at_ms = queued_at_ms;
            existing.attempts = 0;
            return Ok(());
        }
        if self.entries.len() >= self.capacity {
            return Err(SyncError::QueueFull);
        }
        self.entries.push_back(QueuedUpload {
            blob,
            queued_at_ms,
            attempts: 0,
        });
        Ok(())
    }
    pub fn remove_object(&mut self, object_id: &str) {
        self.entries
            .retain(|entry| entry.blob.object_id != object_id);
    }
    pub fn mark_attempt(&mut self, object_id: &str) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.blob.object_id == object_id)
        {
            entry.attempts = entry.attempts.saturating_add(1);
        }
    }
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), SyncError> {
        save_json(path.as_ref(), self)
    }
    pub fn load(path: impl AsRef<Path>, capacity: usize) -> Result<Self, SyncError> {
        let queue: Self = load_json(path.as_ref())?;
        if queue.entries.len() > capacity.max(1) {
            return Err(SyncError::QueueFull);
        }
        Ok(Self {
            entries: queue.entries,
            capacity: capacity.max(1),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConflictRecord {
    pub id: String,
    pub object_id: String,
    pub kind: SyncObjectKind,
    pub base_json: Value,
    pub local_json: Value,
    pub remote_json: Value,
    pub local_vector: VersionVector,
    pub remote_vector: VersionVector,
    pub created_at_ms: u64,
}
impl ConflictRecord {
    pub fn diff(&self) -> ConflictDiff {
        ConflictDiff::from_values(
            &self.object_id,
            &self.base_json,
            &self.local_json,
            &self.remote_json,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConflictField {
    pub path: String,
    pub base: Value,
    pub local: Value,
    pub remote: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConflictDiff {
    pub object_id: String,
    pub fields: Vec<ConflictField>,
}
impl ConflictDiff {
    fn from_values(object_id: &str, base: &Value, local: &Value, remote: &Value) -> Self {
        let mut fields = Vec::new();
        collect_diff(base, local, remote, "", &mut fields);
        Self {
            object_id: object_id.to_owned(),
            fields,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResolutionChoice {
    KeepLocal,
    KeepRemote,
    ManualMerge(Value),
}

#[derive(Clone)]
pub(crate) struct EngineState {
    pub(crate) last_verified_local: BTreeMap<String, SyncObject>,
    pub(crate) offline_queue: OfflineQueue,
    pub(crate) conflicts: BTreeMap<String, ConflictRecord>,
    pub(crate) next_conflict_id: u64,
}
impl Default for EngineState {
    fn default() -> Self {
        Self {
            last_verified_local: BTreeMap::new(),
            offline_queue: OfflineQueue::new(DEFAULT_OFFLINE_QUEUE_CAPACITY),
            conflicts: BTreeMap::new(),
            next_conflict_id: 1,
        }
    }
}

pub(crate) fn conflict_id(state: &mut EngineState) -> String {
    let id = format!("conflict-{}", state.next_conflict_id);
    state.next_conflict_id = state.next_conflict_id.saturating_add(1);
    id
}
pub(crate) fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), SyncError> {
    let bytes = serde_json::to_vec(value).map_err(|_| SyncError::Encryption)?;
    let temp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&temp, bytes).map_err(|_| SyncError::Transport("state write failed".into()))?;
    fs::rename(temp, path).map_err(|_| SyncError::Transport("state replace failed".into()))
}
pub(crate) fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, SyncError> {
    let bytes = fs::read(path).map_err(|_| SyncError::Transport("state read failed".into()))?;
    serde_json::from_slice(&bytes).map_err(|_| SyncError::Decryption)
}

fn collect_diff(
    base: &Value,
    local: &Value,
    remote: &Value,
    path: &str,
    fields: &mut Vec<ConflictField>,
) {
    if local == remote {
        return;
    }
    if local == base || remote == base {
        fields.push(ConflictField {
            path: if path.is_empty() {
                "<root>".into()
            } else {
                path.into()
            },
            base: base.clone(),
            local: local.clone(),
            remote: remote.clone(),
        });
        return;
    }
    match (base, local, remote) {
        (Value::Object(base), Value::Object(local), Value::Object(remote)) => {
            let mut keys = BTreeSet::new();
            keys.extend(base.keys().cloned());
            keys.extend(local.keys().cloned());
            keys.extend(remote.keys().cloned());
            for key in keys {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                collect_diff(
                    base.get(&key).unwrap_or(&Value::Null),
                    local.get(&key).unwrap_or(&Value::Null),
                    remote.get(&key).unwrap_or(&Value::Null),
                    &child,
                    fields,
                );
            }
        }
        _ => fields.push(ConflictField {
            path: if path.is_empty() {
                "<root>".into()
            } else {
                path.into()
            },
            base: base.clone(),
            local: local.clone(),
            remote: remote.clone(),
        }),
    }
}
