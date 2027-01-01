//! Bounded Alfred Script Filter JSON v1/v2 compatibility.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use thiserror::Error;

pub const DEFAULT_MAX_INPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_ITEMS: usize = 1024;

#[derive(Debug, Error)]
pub enum AlfredError {
    #[error("Alfred JSON input exceeds {limit} bytes")]
    InputTooLarge { limit: usize },
    #[error("invalid Alfred JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("Alfred item count exceeds {limit}")]
    TooManyItems { limit: usize },
    #[error("rerun must be finite and between 0.1 and 5 seconds")]
    InvalidRerun,
    #[error("cache seconds must be between 0 and 31,536,000")]
    InvalidCache,
    #[error("script is not eligible to run: {0}")]
    NotRunnable(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlfredLimits {
    pub max_input_bytes: usize,
    pub max_items: usize,
}

impl Default for AlfredLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_items: DEFAULT_MAX_ITEMS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AlfredArg {
    String(String),
    Array(Vec<String>),
}

impl AlfredArg {
    pub fn values(&self) -> Vec<String> {
        match self {
            Self::String(value) => vec![value.clone()],
            Self::Array(values) => values.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AlfredIcon {
    Path(String),
    Detailed {
        #[serde(rename = "type")]
        icon_type: Option<String>,
        #[serde(alias = "path")]
        name: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlfredMod {
    pub subtitle: Option<String>,
    pub arg: Option<AlfredArg>,
    pub valid: Option<bool>,
    pub variables: Option<BTreeMap<String, Value>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlfredMods {
    pub cmd: Option<AlfredMod>,
    pub alt: Option<AlfredMod>,
    pub ctrl: Option<AlfredMod>,
    pub shift: Option<AlfredMod>,
    pub r#fn: Option<AlfredMod>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlfredText {
    pub copy: Option<String>,
    pub largetype: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlfredCache {
    pub seconds: Option<f32>,
    pub loosereload: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlfredItem {
    pub uid: Option<String>,
    pub title: String,
    pub subtitle: Option<String>,
    pub arg: Option<AlfredArg>,
    pub autocomplete: Option<String>,
    pub valid: Option<bool>,
    #[serde(rename = "match")]
    pub match_text: Option<String>,
    #[serde(rename = "type")]
    pub item_type: Option<String>,
    pub icon: Option<AlfredIcon>,
    pub mods: Option<AlfredMods>,
    pub text: Option<AlfredText>,
    pub quicklookurl: Option<String>,
    pub variables: Option<BTreeMap<String, Value>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlfredFilterResponse {
    pub items: Vec<AlfredItem>,
    pub rerun: Option<f32>,
    pub variables: Option<BTreeMap<String, Value>>,
    pub skipknowledge: Option<bool>,
    pub cache: Option<AlfredCache>,
}

pub type AlfredResponse = AlfredFilterResponse;

#[derive(Clone, Debug, PartialEq)]
pub struct SearchCandidate {
    pub uid: Option<String>,
    pub title: String,
    pub subtitle: Option<String>,
    pub args: Vec<String>,
    pub autocomplete: Option<String>,
    pub valid: bool,
    pub match_text: Option<String>,
    pub item_type: Option<String>,
    pub icon: Option<AlfredIcon>,
    pub mods: Option<AlfredMods>,
    pub text: Option<AlfredText>,
    pub quicklookurl: Option<String>,
    pub variables: BTreeMap<String, Value>,
}

impl AlfredFilterResponse {
    pub fn candidates(&self) -> Vec<SearchCandidate> {
        self.items
            .iter()
            .map(|item| SearchCandidate {
                uid: item.uid.clone(),
                title: item.title.clone(),
                subtitle: item.subtitle.clone(),
                args: item.arg.as_ref().map_or_else(Vec::new, AlfredArg::values),
                autocomplete: item.autocomplete.clone(),
                valid: item.valid.unwrap_or(true),
                match_text: item.match_text.clone(),
                item_type: item.item_type.clone(),
                icon: item.icon.clone(),
                mods: item.mods.clone(),
                text: item.text.clone(),
                quicklookurl: item.quicklookurl.clone(),
                variables: item.variables.clone().unwrap_or_default(),
            })
            .collect()
    }
}

pub fn parse_alfred_filter(
    bytes: &[u8],
    limits: AlfredLimits,
) -> Result<AlfredFilterResponse, AlfredError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(AlfredError::InputTooLarge {
            limit: limits.max_input_bytes,
        });
    }
    let response: AlfredFilterResponse = serde_json::from_slice(bytes)?;
    if response.items.len() > limits.max_items {
        return Err(AlfredError::TooManyItems {
            limit: limits.max_items,
        });
    }
    if response
        .rerun
        .is_some_and(|value| !value.is_finite() || !(0.1..=5.0).contains(&value))
    {
        return Err(AlfredError::InvalidRerun);
    }
    if response
        .cache
        .as_ref()
        .and_then(|cache| cache.seconds)
        .is_some_and(|value| !value.is_finite() || !(0.0..=31_536_000.0).contains(&value))
    {
        return Err(AlfredError::InvalidCache);
    }
    Ok(response)
}

pub fn parse_alfred_filter_bounded(bytes: &[u8]) -> Result<AlfredFilterResponse, AlfredError> {
    parse_alfred_filter(bytes, AlfredLimits::default())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptTrustState {
    pub quarantined: bool,
    pub enabled: bool,
    pub explicitly_allowed: bool,
}

impl ScriptTrustState {
    pub fn ensure_runnable(self) -> Result<(), AlfredError> {
        if self.quarantined && !self.explicitly_allowed {
            return Err(AlfredError::NotRunnable("script is quarantined"));
        }
        if !self.enabled {
            return Err(AlfredError::NotRunnable("script is disabled"));
        }
        Ok(())
    }
}

pub type ScriptEligibility = ScriptTrustState;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v1_and_v2_fields_and_maps_array_args() {
        let bytes = r#"{"items":[{"uid":"1","title":"中文","arg":["a","b"],"valid":false,"mods":{"fn":{"arg":"x","variables":{"k":"v"}}},"text":{"copy":"c","largetype":"l"}}],"rerun":0.2,"skipknowledge":true,"variables":{"global":"yes"},"cache":{"seconds":1}}"#.as_bytes();
        let response = parse_alfred_filter_bounded(bytes).expect("valid Alfred JSON");
        assert_eq!(response.candidates()[0].args, ["a", "b"]);
        assert!(!response.candidates()[0].valid);
        assert!(response.variables.is_some());
    }

    #[test]
    fn bounds_and_eligibility_are_fail_closed() {
        assert!(matches!(
            parse_alfred_filter(
                b"{}",
                AlfredLimits {
                    max_input_bytes: 1,
                    max_items: 1
                }
            ),
            Err(AlfredError::InputTooLarge { .. })
        ));
        assert!(
            ScriptTrustState {
                quarantined: true,
                enabled: true,
                explicitly_allowed: false,
            }
            .ensure_runnable()
            .is_err()
        );
    }
}
