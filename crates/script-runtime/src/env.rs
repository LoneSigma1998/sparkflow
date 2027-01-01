use std::collections::{BTreeMap, BTreeSet};

pub fn default_controlled_path() -> String {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"));
        format!(r"{root}\System32;{root}")
    }
    #[cfg(target_os = "macos")]
    {
        String::from("/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        String::from("/usr/bin:/bin:/usr/local/bin")
    }
}

pub(crate) fn sanitized_environment(
    controlled_path: &str,
    explicit: &BTreeMap<String, String>,
    allowed_sensitive: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    result.insert(String::from("PATH"), controlled_path.to_owned());
    for (key, value) in explicit {
        if key != "PATH" && (!is_sensitive_env(key) || allowed_sensitive.contains(key)) {
            result.insert(key.clone(), value.clone());
        }
    }
    result
}

pub(crate) fn is_sensitive_env(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    key.starts_with("SPARKFLOW_")
        || key.starts_with("AWS_")
        || key.starts_with("OPENAI_")
        || key.starts_with("ANTHROPIC_")
        || key.starts_with("GEMINI_")
        || key.contains("_SECRET")
        || key.contains("_TOKEN")
        || key.contains("_API_KEY")
        || key.contains("_PASSWORD")
        || key.contains("_PRIVATE_KEY")
        || key.ends_with("SECRET")
        || key.ends_with("TOKEN")
        || key.ends_with("PASSWORD")
        || key.ends_with("PRIVATE_KEY")
}
