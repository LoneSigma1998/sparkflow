use crate::{ExtractedEntry, ImportedNode};
use plist::Value;
use std::collections::BTreeSet;

pub fn analyze_plist(value: &Value, entries: &[ExtractedEntry]) -> Vec<ImportedNode> {
    let objects = match value {
        Value::Dictionary(map) => map.get("objects").and_then(Value::as_array),
        _ => None,
    };
    if let Some(objects) = objects {
        let nodes: Vec<_> = objects
            .iter()
            .enumerate()
            .filter_map(|(index, object)| analyze_object(index, object, entries))
            .collect();
        if !nodes.is_empty() {
            return nodes;
        }
    }
    let mut text = String::new();
    collect_strings(value, &mut text);
    vec![ImportedNode {
        id: "node-0".into(),
        uid: None,
        title: None,
        node_type: "workflow".into(),
        capabilities: vec!["static-analysis".into()],
        blocking_reasons: detect_blocking_reasons(&text).into_iter().collect(),
        enabled: false,
        quarantined: true,
    }]
}

fn analyze_object(index: usize, value: &Value, entries: &[ExtractedEntry]) -> Option<ImportedNode> {
    let dictionary = value.as_dictionary()?;
    let node_type = dictionary
        .get("type")
        .and_then(Value::as_string)
        .unwrap_or("unknown")
        .to_owned();
    let uid = dictionary
        .get("uid")
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);
    let title = dictionary
        .get("title")
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);
    let mut text = String::new();
    collect_strings(value, &mut text);
    let lower_type = node_type.to_ascii_lowercase();
    let mut capabilities = BTreeSet::new();
    for (needle, capability) in [
        ("hotkey", "hotkey"),
        ("keyword", "keyword"),
        ("snippet", "snippet"),
        ("scriptfilter", "script-filter"),
        ("script filter", "script-filter"),
        ("runscript", "run-script"),
        ("run script", "run-script"),
        ("openurl", "open-url"),
        ("open url", "open-url"),
        ("copytoclipboard", "copy-to-clipboard"),
        ("copy to clipboard", "copy-to-clipboard"),
        ("timer", "schedule"),
    ] {
        if lower_type.contains(needle) {
            capabilities.insert(capability.to_string());
        }
    }
    if capabilities.is_empty() {
        capabilities.insert("static-analysis".into());
    }
    let mut reasons = detect_blocking_reasons(&text);
    if entries
        .iter()
        .any(|entry| entry.binary && text.contains(&entry.path))
    {
        reasons.insert("external closed binary".into());
    }
    Some(ImportedNode {
        id: format!("node-{index}"),
        uid,
        title,
        node_type,
        capabilities: capabilities.into_iter().collect(),
        blocking_reasons: reasons.into_iter().collect(),
        enabled: false,
        quarantined: true,
    })
}

pub fn detect_blocking_reasons(text: &str) -> BTreeSet<String> {
    let lower = text.to_ascii_lowercase();
    let mut reasons = BTreeSet::new();
    if lower.contains("applescript") || lower.contains("osascript") {
        reasons.insert("AppleScript / osascript".into());
    }
    if lower.contains("jxa")
        || lower.contains("javascript for automation")
        || lower.contains("osascript -l javascript")
    {
        reasons.insert("JXA".into());
    }
    if lower.contains("alfred ui script")
        || lower.contains("ui script")
        || lower.contains("alfreduiscript")
    {
        reasons.insert("Alfred UI Script".into());
    }
    if lower.contains("alfred_workflow_")
        || lower.contains("alfred preferences")
        || lower.contains("alfred_preferences")
    {
        reasons.insert("private environment variable".into());
    }
    reasons
}

pub fn scan_script_text(text: &str) -> BTreeSet<String> {
    let mut reasons = detect_blocking_reasons(text);
    let lower = text.to_ascii_lowercase();
    if lower.contains("tell application")
        || lower.contains("using terms from")
        || lower.contains("end tell")
    {
        reasons.insert("AppleScript bundled script".into());
    }
    if lower.contains("objc.import") || lower.contains("application.currentapplication") {
        reasons.insert("JXA bundled script".into());
    }
    if lower.contains("osascript") {
        reasons.insert("osascript in bundled script".into());
    }
    for token in text.split_whitespace() {
        let token =
            token.trim_matches(|c: char| c == '"' || c == '\'' || c == '(' || c == ')' || c == ';');
        if token.starts_with('/')
            && token.matches('/').count() >= 2
            && !token.starts_with("/usr/bin/env")
        {
            reasons.insert("external absolute-path binary".into());
            break;
        }
    }
    reasons
}

fn collect_strings(value: &Value, output: &mut String) {
    match value {
        Value::String(string) => {
            output.push_str(string);
            output.push('\n');
        }
        Value::Array(values) => values.iter().for_each(|item| collect_strings(item, output)),
        Value::Dictionary(map) => {
            for (key, item) in map {
                output.push_str(key);
                output.push('\n');
                collect_strings(item, output);
            }
        }
        _ => {}
    }
}
