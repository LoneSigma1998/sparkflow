use crate::model::{ObjectFormat, SyncError, SyncObject};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Conflict {
    pub object_id: String,
    pub base: Value,
    pub left: Value,
    pub right: Value,
    pub fields: BTreeSet<String>,
}
#[derive(Clone, Debug, PartialEq)]
pub enum MergeOutcome {
    Merged(SyncObject),
    Conflict(Conflict),
}

pub fn merge_objects(
    base: &SyncObject,
    left: &SyncObject,
    right: &SyncObject,
) -> Result<MergeOutcome, SyncError> {
    if base.id != left.id
        || base.id != right.id
        || base.kind != left.kind
        || base.kind != right.kind
    {
        return Err(SyncError::Conflict(
            "objects have different identities".into(),
        ));
    }
    let base_value = parse_payload(base)?;
    let left_value = parse_payload(left)?;
    let right_value = parse_payload(right)?;
    let mut fields = BTreeSet::new();
    let merged = merge_value(
        Some(&base_value),
        Some(&left_value),
        Some(&right_value),
        "",
        &mut fields,
    );
    if !fields.is_empty() {
        return Ok(MergeOutcome::Conflict(Conflict {
            object_id: base.id.clone(),
            base: base.payload.clone(),
            left: left.payload.clone(),
            right: right.payload.clone(),
            fields,
        }));
    }
    let Some(value) = merged else {
        return Err(SyncError::Conflict("merge deleted the root object".into()));
    };
    let mut result = left.clone();
    result.payload = serialize_payload(&value, &left.format)?;
    result.version_vector.merge(&right.version_vector);
    Ok(MergeOutcome::Merged(result))
}

fn parse_payload(object: &SyncObject) -> Result<Value, SyncError> {
    if object.format == ObjectFormat::Toml
        && let Some(text) = object.payload.as_str()
    {
        let value = text
            .parse::<toml::Value>()
            .map_err(|e| SyncError::Conflict(format!("invalid TOML: {e}")))?;
        return serde_json::to_value(value).map_err(|e| SyncError::Conflict(e.to_string()));
    }
    Ok(object.payload.clone())
}
fn serialize_payload(value: &Value, format: &ObjectFormat) -> Result<Value, SyncError> {
    if *format == ObjectFormat::Toml {
        let toml_value = toml::Value::try_from(value.clone())
            .map_err(|e| SyncError::Conflict(format!("cannot serialize TOML: {e}")))?;
        return Ok(Value::String(
            toml::to_string_pretty(&toml_value).map_err(|e| SyncError::Conflict(e.to_string()))?,
        ));
    }
    Ok(value.clone())
}

fn merge_value(
    base: Option<&Value>,
    left: Option<&Value>,
    right: Option<&Value>,
    path: &str,
    conflicts: &mut BTreeSet<String>,
) -> Option<Value> {
    if left == right {
        return left.cloned();
    }
    if left == base {
        return right.cloned();
    }
    if right == base {
        return left.cloned();
    }
    match (base, left, right) {
        (Some(Value::Object(b)), Some(Value::Object(l)), Some(Value::Object(r))) => {
            let mut keys = BTreeSet::new();
            keys.extend(b.keys().cloned());
            keys.extend(l.keys().cloned());
            keys.extend(r.keys().cloned());
            let mut out = Map::new();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let merged = merge_value(
                    b.get(&key),
                    l.get(&key),
                    r.get(&key),
                    &child_path,
                    conflicts,
                );
                if let Some(value) = merged {
                    out.insert(key, value);
                }
            }
            Some(Value::Object(out))
        }
        _ => {
            conflicts.insert(if path.is_empty() {
                "<root>".into()
            } else {
                path.into()
            });
            left.cloned()
        }
    }
}
