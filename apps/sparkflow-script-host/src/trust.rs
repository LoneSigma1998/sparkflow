//! Cryptographic trust binding and capability authorization for `sparkflow-script-host`.
//!
//! Every script execution request is bound to canonical SHA-256 digests of the
//! resolved interpreter, script bytes (or args), static environment, dependency
//! lock file/digest, signer, canonical capability parameters, exact resource
//! scope, and explicit policy version. Any mutation to any field of the trust
//! tuple invalidates grant reuse fail-closed.

use super::helpers::script_resource;
use super::sha256::sha256_hex;
use super::{HostError, ScriptSpec};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sparkflow_core_capability::{
    AuthorizationRequest, Capability, CapabilityBroker, EffectClass, Policy, ResourceScope,
    Signature, TrustBinding,
};
use sparkflow_script_runtime::default_controlled_path;
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub const SCRIPT_EXECUTE_CAPABILITY: &str = "script.execute";
pub const DEFAULT_LOCAL_SIGNER: &str = "sparkflow.script-host.local";
pub const DEFAULT_POLICY_VERSION: &str = "sparkflow.script-host.policy.v1";

const WORKFLOW_SCHEMA: &str = "sparkflow.script-host.workflow.v1";
const UNLOCKED_LOCK_KIND: &str = "script-host-unlocked";
const DEPENDENCY_LOCK_FILENAME: &str = "dependency.lock";
const QUERY_ENV_KEY: &str = "SPARKFLOW_QUERY";
const SHA256_PREFIX: &str = "sha256:";
const MAX_SCRIPT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROGRAM_DIGEST_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DEPENDENCY_LOCK_BYTES: u64 = 1024 * 1024;
const MAX_SIGNER_LEN: usize = 256;
const MAX_POLICY_VERSION_LEN: usize = 128;
#[cfg(target_os = "macos")]
const MACOS_SIP_SHELL_DIRS: &[&str] = &["/bin", "/usr/bin"];

/// Authorized script trust tuple paired with the single canonical absolute
/// executable path bound into `workflow_hash` and `capability.parameters`.
#[derive(Clone, Debug)]
pub struct AuthorizedExecutionSpec {
    pub request: AuthorizationRequest,
    pub resolved_program: PathBuf,
}

#[derive(Serialize)]
struct CanonicalWorkflowDoc<'a> {
    args: &'a [String],
    env_entries_sha256: &'a str,
    env_keys: Vec<&'a str>,
    program: &'a str,
    program_digest: &'a str,
    program_digest_source: &'static str,
    schema: &'static str,
    script_digest_source: &'static str,
    script_path: Option<&'a str>,
    script_sha256: &'a str,
}

#[derive(Serialize)]
struct UnlockedDependencyDoc<'a> {
    kind: &'static str,
    program: &'a str,
    script_sha256: &'a str,
}

/// Computes the canonical `AuthorizedExecutionSpec` binding all six trust
/// dimensions and returning the single canonical executable path that MUST be
/// spawned.
pub fn build_authorized_execution_spec(
    spec: &ScriptSpec,
    default_timeout: Duration,
) -> Result<AuthorizedExecutionSpec, HostError> {
    build_authorized_execution_spec_with_path(spec, default_timeout, &default_controlled_path())
}

/// Computes the canonical `AuthorizedExecutionSpec` using an explicit
/// controlled PATH for bare command resolution.
pub fn build_authorized_execution_spec_with_path(
    spec: &ScriptSpec,
    default_timeout: Duration,
    controlled_path: &str,
) -> Result<AuthorizedExecutionSpec, HostError> {
    let resolved_program = resolve_controlled_program(&spec.program, controlled_path)?;
    let resolved_program_str = resolved_program
        .to_str()
        .ok_or_else(|| {
            HostError::CapabilityDenied("resolved script program path must be valid UTF-8".into())
        })?
        .to_owned();
    let program_digest = compute_program_digest(&resolved_program)?;
    let script_path = discover_script_file(&spec.args);
    let (script_path_str, script_digest, digest_source) =
        compute_script_digest(script_path.as_deref(), &spec.args)?;

    let env_keys: Vec<&str> = spec.env.keys().map(String::as_str).collect();
    let static_env: BTreeMap<&str, &str> = spec
        .env
        .iter()
        .filter(|(key, _)| key.as_str() != QUERY_ENV_KEY)
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let env_entries_sha256 = sha256_hex(&serde_json::to_vec(&static_env)?);

    let workflow_doc = CanonicalWorkflowDoc {
        args: &spec.args,
        env_entries_sha256: &env_entries_sha256,
        env_keys,
        program: &resolved_program_str,
        program_digest: &program_digest,
        program_digest_source: "file",
        schema: WORKFLOW_SCHEMA,
        script_digest_source: digest_source,
        script_path: script_path_str.as_deref(),
        script_sha256: &script_digest,
    };
    let workflow_hash = sha256_hex(&serde_json::to_vec(&workflow_doc)?);

    let dependency_lock_hash = compute_dependency_lock_hash(
        spec.dependency_lock_hash.as_deref(),
        script_path.as_deref(),
        &resolved_program_str,
        &script_digest,
    )?;

    let signer = validate_signer(spec.signer.as_deref())?;
    let policy_version = validate_policy_version(spec.policy_version.as_deref())?;

    let effective_timeout_ms = spec
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(default_timeout)
        .min(default_timeout)
        .as_millis()
        .min(u64::MAX as u128) as u64;

    let capability = Capability {
        name: SCRIPT_EXECUTE_CAPABILITY.into(),
        parameters: serde_json::json!({
            "args": spec.args,
            "program": resolved_program_str,
            "script_path": script_path_str,
            "timeout_ms": effective_timeout_ms,
        }),
    }
    .normalized();

    let scope_target = script_path_str
        .as_deref()
        .unwrap_or(resolved_program_str.as_str());
    let resource = script_resource(scope_target)?;
    ResourceScope::exact([resource.as_str()]).map_err(|error| {
        HostError::CapabilityDenied(format!("invalid resource scope: {error:?}"))
    })?;

    Ok(AuthorizedExecutionSpec {
        request: AuthorizationRequest {
            capability,
            resource,
            effect: EffectClass::Reversible,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            workflow_hash,
            dependency_lock_hash,
            signer,
            policy_version,
        },
        resolved_program,
    })
}

/// Computes the canonical `AuthorizationRequest` binding all six trust dimensions
/// for a script execution request.
pub fn build_script_authorization_request(
    spec: &ScriptSpec,
    default_timeout: Duration,
) -> Result<AuthorizationRequest, HostError> {
    build_authorized_execution_spec(spec, default_timeout).map(|authorized| authorized.request)
}

/// Computes the canonical `TrustBinding` for a script specification.
pub fn build_script_trust_binding(
    spec: &ScriptSpec,
    default_timeout: Duration,
) -> Result<TrustBinding, HostError> {
    let request = build_script_authorization_request(spec, default_timeout)?;
    trust_binding_from_request(&request)
}

pub(crate) fn trust_binding_from_request(
    request: &AuthorizationRequest,
) -> Result<TrustBinding, HostError> {
    let binding = request.grant_binding().map_err(|error| {
        HostError::CapabilityDenied(format!("invalid grant binding: {error:?}"))
    })?;
    Ok(TrustBinding {
        workflow_hash: binding.workflow_hash,
        dependency_lock_hash: binding.dependency_lock_hash,
        signer: binding.signer,
        capability: binding.capability,
        scope: binding.scope,
        policy_version: binding.policy_version,
    })
}

pub(crate) fn broker_for_binding(
    binding: &TrustBinding,
    enforced_policy_version: &str,
) -> CapabilityBroker {
    let mut broker = CapabilityBroker::new(
        Signature {
            signer: binding.signer.clone(),
            algorithm: "sha256-trust-binding".into(),
            value: binding.digest(),
        },
        Policy {
            version: enforced_policy_version.to_owned(),
            allow_pure: true,
            allow_reversible: false,
            sensitive_capabilities: Vec::new(),
        },
    );
    broker.register_capability(binding.capability.normalized());
    broker
}

fn denied(msg: impl Into<String>) -> HostError {
    HostError::CapabilityDenied(msg.into())
}

fn is_forbidden_sentinel(value: &str) -> bool {
    value.eq_ignore_ascii_case("local")
        || value.eq_ignore_ascii_case("script-host")
        || value.eq_ignore_ascii_case("sparkflow-script-host")
}

/// Resolves `program` once against `controlled_path` (never the ambient process
/// `PATH` or untrusted request `env["PATH"]`), canonicalizes it, and verifies
/// it is an existing regular executable file. Relative paths and unresolved
/// binaries fail closed.
pub fn resolve_controlled_program(
    program: &str,
    controlled_path: &str,
) -> Result<PathBuf, HostError> {
    if program.is_empty()
        || program != program.trim()
        || program.contains('\0')
        || program.chars().any(char::is_control)
    {
        return Err(denied("invalid script program"));
    }
    #[cfg(target_os = "macos")]
    if matches!(program, "sh" | "/bin/sh" | "bash" | "/bin/bash") {
        return resolve_macos_sip_shell(program);
    }
    if program.contains('/') || program.contains('\\') {
        let path = Path::new(program);
        if !path.is_absolute() {
            return Err(denied(format!(
                "relative script program path `{program}` is forbidden"
            )));
        }
        let canonical = fs::canonicalize(path).map_err(|e| {
            denied(format!(
                "script program `{program}` cannot be resolved: {e}"
            ))
        })?;
        validate_canonical_executable(&canonical)?;
        return Ok(canonical);
    }
    let mut components = Path::new(program).components();
    if !matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(denied(format!(
            "invalid bare script program name `{program}`"
        )));
    }
    for dir in std::env::split_paths(controlled_path) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        if let Some(canonical) = try_resolve_candidate(&dir.join(program))? {
            return Ok(canonical);
        }
    }
    Err(denied(format!(
        "script program `{program}` not found in controlled PATH"
    )))
}

fn try_resolve_candidate(candidate: &Path) -> Result<Option<PathBuf>, HostError> {
    let Ok(meta) = fs::metadata(candidate) else {
        return Ok(None);
    };
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return Ok(None);
    }
    let canonical = fs::canonicalize(candidate).map_err(|e| {
        denied(format!(
            "resolved script program `{}` cannot be canonicalized: {e}",
            candidate.display()
        ))
    })?;
    validate_canonical_executable(&canonical)?;
    Ok(Some(canonical))
}

#[cfg(target_os = "macos")]
fn resolve_macos_sip_shell(program: &str) -> Result<PathBuf, HostError> {
    let bare = match program {
        "sh" | "/bin/sh" => "sh",
        "bash" | "/bin/bash" => "bash",
        _ => return Err(denied(format!("unsupported macOS SIP shell `{program}`"))),
    };
    for dir in MACOS_SIP_SHELL_DIRS {
        if let Some(canonical) = try_resolve_candidate(&Path::new(dir).join(bare))? {
            if !MACOS_SIP_SHELL_DIRS
                .iter()
                .any(|root| canonical.starts_with(root))
            {
                return Err(denied(format!(
                    "macOS shell `{program}` resolved outside SIP-protected directories: {}",
                    canonical.display()
                )));
            }
            return Ok(canonical);
        }
    }
    Err(denied(format!(
        "macOS shell `{program}` not found in SIP-protected directories"
    )))
}

fn validate_canonical_executable(path: &Path) -> Result<(), HostError> {
    if !path.is_absolute() {
        return Err(denied(format!(
            "resolved script program `{}` is not absolute",
            path.display()
        )));
    }
    if path.to_str().is_none() {
        return Err(denied("resolved script program path must be valid UTF-8"));
    }
    let meta = fs::metadata(path).map_err(|e| {
        denied(format!(
            "resolved script program `{}` is not accessible: {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return Err(denied(format!(
            "resolved script program `{}` is not a regular executable file",
            path.display()
        )));
    }
    Ok(())
}

fn compute_program_digest(path: &Path) -> Result<String, HostError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
            .share_mode(1); // FILE_SHARE_READ
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(denied(format!("program `{}` is a symlink", path.display())));
        }
        Err(e) => return Err(denied(format!("open `{}` failed: {e}", path.display()))),
    };
    let fmeta = file
        .metadata()
        .map_err(|e| denied(format!("stat `{}` failed: {e}", path.display())))?;
    if fmeta.file_type().is_symlink() || !fmeta.is_file() {
        return Err(denied(format!("program `{}` not regular", path.display())));
    }
    #[cfg(unix)]
    if (fmeta.permissions().mode() & 0o111) == 0 {
        return Err(denied(format!(
            "program `{}` not executable",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (fmeta.file_attributes() & 0x0400) != 0 {
            return Err(denied(format!("program `{}` is reparse", path.display())));
        }
    }
    let expected_len = fmeta.len();
    if expected_len > MAX_PROGRAM_DIGEST_BYTES {
        return Err(denied(format!(
            "program `{}` exceeds {MAX_PROGRAM_DIGEST_BYTES} bytes",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_read: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(denied(format!("read `{}` failed: {e}", path.display()))),
        };
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_PROGRAM_DIGEST_BYTES {
            return Err(denied(format!(
                "program `{}` grew past {MAX_PROGRAM_DIGEST_BYTES} bytes",
                path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    if total_read != expected_len {
        return Err(denied(format!(
            "program `{}` size changed ({total_read} != {expected_len})",
            path.display()
        )));
    }
    Ok(hex::encode(hasher.finalize()))
}

fn is_inline_code_flag(arg: &str) -> bool {
    matches!(arg, "-c" | "-e" | "--eval")
        || arg.eq_ignore_ascii_case("-command")
        || arg.eq_ignore_ascii_case("-encodedcommand")
}

fn discover_script_file(args: &[String]) -> Option<PathBuf> {
    let mut index = 0;
    let mut after_double_dash = false;
    while index < args.len() {
        let arg = &args[index];
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                index += 1;
                continue;
            }
            if is_inline_code_flag(arg) {
                index += 2;
                continue;
            }
            if arg.starts_with('-') {
                index += 1;
                continue;
            }
        }
        if !arg.is_empty()
            && !arg.contains('\0')
            && let Ok(meta) = fs::metadata(arg)
            && meta.is_file()
            && let Ok(canonical) = fs::canonicalize(arg)
        {
            return Some(canonical);
        }
        index += 1;
    }
    None
}

fn compute_script_digest(
    script_path: Option<&Path>,
    args: &[String],
) -> Result<(Option<String>, String, &'static str), HostError> {
    let args_digest =
        || -> Result<String, HostError> { Ok(sha256_hex(&serde_json::to_vec(args)?)) };
    let Some(path) = script_path else {
        return Ok((None, args_digest()?, "args"));
    };
    let path_str = path.to_string_lossy().into_owned();
    match read_bounded_regular_file(path, MAX_SCRIPT_FILE_BYTES, false) {
        Ok(bytes) => Ok((Some(path_str), sha256_hex(&bytes), "file")),
        Err(error @ HostError::CapabilityDenied(_)) => Err(error),
        Err(HostError::Io(_)) => Ok((Some(path_str), args_digest()?, "args")),
        Err(other) => Err(other),
    }
}

fn compute_dependency_lock_hash(
    explicit: Option<&str>,
    script_path: Option<&Path>,
    resolved_program: &str,
    script_digest: &str,
) -> Result<String, HostError> {
    if let Some(raw) = explicit {
        return validate_dependency_lock_hash(raw);
    }
    if let Some(parent) = script_path.and_then(Path::parent) {
        let lock_path = parent.join(DEPENDENCY_LOCK_FILENAME);
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(denied("dependency.lock must be a regular non-symlink file"));
                }
                let bytes = read_bounded_regular_file(&lock_path, MAX_DEPENDENCY_LOCK_BYTES, true)?;
                return Ok(sha256_hex(&bytes));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(denied(format!(
                    "unable to inspect dependency.lock: {error}"
                )));
            }
        }
    }
    let unlocked_doc = UnlockedDependencyDoc {
        kind: UNLOCKED_LOCK_KIND,
        program: resolved_program,
        script_sha256: script_digest,
    };
    Ok(sha256_hex(&serde_json::to_vec(&unlocked_doc)?))
}

fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    forbid_symlink: bool,
) -> Result<Vec<u8>, HostError> {
    if forbid_symlink {
        let sym_meta = fs::symlink_metadata(path)?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return Err(denied("file must be a regular non-symlink file"));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    if forbid_symlink {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if forbid_symlink && error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(denied("file must be a regular non-symlink file"));
        }
        Err(error) => return Err(HostError::Io(error)),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(denied("target path must be a regular file"));
    }
    if meta.len() > max_bytes {
        return Err(denied(format!(
            "file exceeds maximum hashable size ({max_bytes} bytes)"
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(denied(format!(
            "file exceeds maximum hashable size ({max_bytes} bytes)"
        )));
    }
    Ok(bytes)
}

fn validate_dependency_lock_hash(raw: &str) -> Result<String, HostError> {
    if raw.is_empty() || raw != raw.trim() || is_forbidden_sentinel(raw) {
        return Err(denied(
            "dependency_lock_hash must be a valid 64-hex SHA-256 digest",
        ));
    }
    let hex_part = raw.strip_prefix(SHA256_PREFIX).unwrap_or(raw);
    if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(denied(
            "dependency_lock_hash must contain 64 hex characters",
        ));
    }
    Ok(hex_part.to_ascii_lowercase())
}

fn validate_signer(signer: Option<&str>) -> Result<String, HostError> {
    let Some(raw) = signer else {
        return Ok(DEFAULT_LOCAL_SIGNER.to_owned());
    };
    if raw.is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_SIGNER_LEN
        || raw.chars().any(char::is_control)
        || is_forbidden_sentinel(raw)
    {
        return Err(denied(
            "signer must be a non-empty trimmed non-sentinel identifier",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_policy_version(policy_version: Option<&str>) -> Result<String, HostError> {
    let Some(raw) = policy_version else {
        return Ok(DEFAULT_POLICY_VERSION.to_owned());
    };
    if raw.is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_POLICY_VERSION_LEN
        || is_forbidden_sentinel(raw)
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
    {
        return Err(denied(
            "policy_version must be an explicit non-sentinel identifier",
        ));
    }
    Ok(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostConfig, QUERY_TIMEOUT, ScriptHostServer};
    use std::os::unix::fs::symlink;

    fn is_sha256_hex(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn script_spec_for_file(path: &Path) -> ScriptSpec {
        let mut spec = ScriptSpec::new("/bin/sh");
        spec.args = vec![path.to_string_lossy().into_owned()];
        spec.env.insert("LANG".into(), "C.UTF-8".into());
        spec.env.insert("SPARKFLOW_QUERY".into(), "initial".into());
        spec
    }

    #[test]
    fn hashes_are_canonical_sha256_with_zero_sentinels() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("filter.sh");
        fs::write(&script, "#!/bin/sh\necho ok\n").expect("write script");

        let spec = script_spec_for_file(&script);
        let req = build_script_authorization_request(&spec, QUERY_TIMEOUT).expect("auth request");

        assert!(
            is_sha256_hex(&req.workflow_hash),
            "got {}",
            req.workflow_hash
        );
        assert!(
            is_sha256_hex(&req.dependency_lock_hash),
            "got {}",
            req.dependency_lock_hash
        );
        assert_ne!(req.workflow_hash, "script-host");
        assert_ne!(req.dependency_lock_hash, "local");
        assert_eq!(req.signer, DEFAULT_LOCAL_SIGNER);
        assert_eq!(req.policy_version, DEFAULT_POLICY_VERSION);
        assert_eq!(req.capability.name, SCRIPT_EXECUTE_CAPABILITY);
        assert!(req.resource.starts_with("script://"));
        assert!(req.resource.ends_with("filter.sh"));
        assert_eq!(req.capability.parameters["timeout_ms"], 120);
        assert!(req.capability.parameters["script_path"].is_string());
        assert!(req.capability.parameters["program"].is_string());
        assert!(req.capability.parameters["args"].is_array());
    }

    #[test]
    fn per_keystroke_query_changes_preserve_grant_while_static_env_change_breaks_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("filter.sh");
        fs::write(&script, "#!/bin/sh\necho ok\n").expect("write script");

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
        let base = script_spec_for_file(&script);
        server
            .grant_scoped_trust("g-query", &base)
            .expect("grant scoped trust");

        let mut next_keystroke = base.clone();
        next_keystroke.grant_id = Some("g-query".into());
        next_keystroke.query = Some("hello world".into());
        next_keystroke
            .env
            .insert("SPARKFLOW_QUERY".into(), "hello world".into());
        server
            .authorize_spec(&next_keystroke)
            .expect("per-keystroke query change must still match grant");

        let mut env_tampered = next_keystroke.clone();
        env_tampered
            .env
            .insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
        assert!(server.authorize_spec(&env_tampered).is_err());

        let mut env_value_changed = next_keystroke;
        env_value_changed.env.insert("LANG".into(), "POSIX".into());
        assert!(server.authorize_spec(&env_value_changed).is_err());
    }

    #[test]
    fn modifying_script_bytes_changes_workflow_hash_and_breaks_grant_reuse() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("tool.sh");
        fs::write(&script, "#!/bin/sh\nprintf v1\n").expect("write v1");

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
        let mut spec = script_spec_for_file(&script);
        let req_v1 = server
            .build_authorization_request(&spec)
            .expect("request v1");
        server
            .grant_scoped_trust("g-script-bytes", &spec)
            .expect("grant");
        spec.grant_id = Some("g-script-bytes".into());
        server.authorize_spec(&spec).expect("v1 authorized");

        fs::write(&script, "#!/bin/sh\nprintf v2\n").expect("write v2");
        let req_v2 = server
            .build_authorization_request(&spec)
            .expect("request v2");
        assert_ne!(req_v1.workflow_hash, req_v2.workflow_hash);
        assert!(
            server.authorize_spec(&spec).is_err(),
            "modified script bytes must reject existing grant"
        );
    }

    #[test]
    fn modifying_dependency_lock_file_or_hash_breaks_grant_reuse() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("locked.sh");
        let lock = dir.path().join("dependency.lock");
        fs::write(&script, "#!/bin/sh\nprintf ok\n").expect("write script");
        fs::write(&lock, "pkg-a==1.0.0\n").expect("write lock v1");

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
        let mut spec = script_spec_for_file(&script);
        let req_v1 = server
            .build_authorization_request(&spec)
            .expect("req lock v1");
        assert_eq!(req_v1.dependency_lock_hash, sha256_hex(b"pkg-a==1.0.0\n"));

        server
            .grant_scoped_trust("g-lock-file", &spec)
            .expect("grant");
        spec.grant_id = Some("g-lock-file".into());
        server.authorize_spec(&spec).expect("lock v1 allowed");

        fs::write(&lock, "pkg-a==1.0.1\n").expect("write lock v2");
        let req_v2 = server
            .build_authorization_request(&spec)
            .expect("req lock v2");
        assert_ne!(req_v1.dependency_lock_hash, req_v2.dependency_lock_hash);
        assert!(
            server.authorize_spec(&spec).is_err(),
            "modified dependency.lock must break grant reuse"
        );

        let mut explicit = script_spec_for_file(&script);
        explicit.dependency_lock_hash = Some("1".repeat(64));
        server
            .grant_scoped_trust("g-lock-explicit", &explicit)
            .expect("grant explicit");
        explicit.grant_id = Some("g-lock-explicit".into());
        server.authorize_spec(&explicit).expect("explicit lock ok");

        explicit.dependency_lock_hash = Some("2".repeat(64));
        assert!(
            server.authorize_spec(&explicit).is_err(),
            "changed dependency_lock_hash must break grant reuse"
        );
    }

    #[test]
    fn symlink_dependency_lock_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("run.sh");
        let external = dir.path().join("real.lock");
        let lock_link = dir.path().join("dependency.lock");
        fs::write(&script, "#!/bin/sh\necho hi\n").expect("write script");
        fs::write(&external, "dep==1\n").expect("write external");
        symlink(&external, &lock_link).expect("symlink");

        let spec = script_spec_for_file(&script);
        let err = build_script_authorization_request(&spec, QUERY_TIMEOUT)
            .expect_err("symlinked dependency.lock must fail closed");
        assert!(err.to_string().contains("non-symlink"));
    }

    #[test]
    fn modifying_args_signer_params_scope_or_policy_breaks_grant_reuse() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script_a = dir.path().join("a.sh");
        let script_b = dir.path().join("b.sh");
        fs::write(&script_a, "#!/bin/sh\necho a\n").expect("write a");
        fs::write(&script_b, "#!/bin/sh\necho a\n").expect("write b");

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
        let mut base = script_spec_for_file(&script_a);
        base.timeout_ms = Some(80);
        base.signer = Some("org.sparkflow.trusted".into());
        base.policy_version = Some(DEFAULT_POLICY_VERSION.into());
        server
            .grant_scoped_trust("g-tuple", &base)
            .expect("grant tuple");
        base.grant_id = Some("g-tuple".into());
        server.authorize_spec(&base).expect("exact tuple allowed");

        // 1. args, 2. signer, 3. capability params, 4. resource_scope, 5. policy_version
        let mut diff_args = base.clone();
        diff_args.args.push("--extra".into());
        assert!(server.authorize_spec(&diff_args).is_err());

        let mut diff_signer = base.clone();
        diff_signer.signer = Some("org.sparkflow.other".into());
        assert!(server.authorize_spec(&diff_signer).is_err());

        let mut diff_params = base.clone();
        diff_params.timeout_ms = Some(100);
        assert!(server.authorize_spec(&diff_params).is_err());

        let mut diff_scope = base.clone();
        diff_scope.args = vec![script_b.to_string_lossy().into_owned()];
        assert!(server.authorize_spec(&diff_scope).is_err());

        let mut diff_policy = base.clone();
        diff_policy.policy_version = Some("sparkflow.script-host.policy.v2".into());
        assert!(server.authorize_spec(&diff_policy).is_err());
    }

    #[test]
    fn sentinel_and_malformed_trust_inputs_fail_closed() {
        let mut bad_lock = ScriptSpec::new("/bin/sh");
        bad_lock.dependency_lock_hash = Some("local".into());
        assert!(build_script_authorization_request(&bad_lock, QUERY_TIMEOUT).is_err());

        bad_lock.dependency_lock_hash = Some("not-a-hex-digest".into());
        assert!(build_script_authorization_request(&bad_lock, QUERY_TIMEOUT).is_err());

        let mut bad_signer = ScriptSpec::new("/bin/sh");
        bad_signer.signer = Some("   ".into());
        assert!(build_script_authorization_request(&bad_signer, QUERY_TIMEOUT).is_err());

        bad_signer.signer = Some("script-host".into());
        assert!(build_script_authorization_request(&bad_signer, QUERY_TIMEOUT).is_err());

        let mut bad_policy = ScriptSpec::new("/bin/sh");
        bad_policy.policy_version = Some("local".into());
        assert!(build_script_authorization_request(&bad_policy, QUERY_TIMEOUT).is_err());

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
        let mut mismatched_policy = ScriptSpec::new("/bin/sh");
        mismatched_policy.policy_version = Some("sparkflow.script-host.policy.v2".into());
        assert!(
            server.authorize_spec(&mismatched_policy).is_err(),
            "ungranted request with non-host policy version must fail closed"
        );
    }

    #[test]
    fn allow_once_session_ttl_revoke_and_legacy_json_compat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("compat.sh");
        fs::write(&script, "#!/bin/sh\nprintf ok\n").expect("write script");

        // Legacy JSON payload without optional trust fields must deserialize cleanly.
        let legacy_json = serde_json::json!({
            "program": "/bin/sh",
            "args": [script.to_string_lossy()],
            "env": {"LANG": "C.UTF-8"},
            "query": "abc",
            "timeout_ms": 100,
            "quarantined": false,
            "enabled": true,
            "explicitly_allowed": false
        });
        let legacy: ScriptSpec =
            serde_json::from_value(legacy_json).expect("legacy ScriptSpec must deserialize");
        assert!(legacy.dependency_lock_hash.is_none());
        assert!(legacy.signer.is_none());
        assert!(legacy.policy_version.is_none());
        assert!(legacy.grant_id.is_none());

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");

        // AllowOnce grant is consumed on first authorized call and fails closed on reuse.
        server
            .grant_allow_once("once-1", &legacy)
            .expect("grant allow once");
        let mut with_once = legacy.clone();
        with_once.grant_id = Some("once-1".into());
        server
            .authorize_spec(&with_once)
            .expect("first allow-once use");
        assert!(
            server.authorize_spec(&with_once).is_err(),
            "allow-once grant must not authorize a second request"
        );

        // SessionTtl grant succeeds before revocation and fails closed once revoked.
        server
            .grant_session_ttl("sess-1", &legacy, Duration::from_secs(60))
            .expect("grant session ttl");
        let mut with_sess = legacy.clone();
        with_sess.grant_id = Some("sess-1".into());
        server
            .authorize_spec(&with_sess)
            .expect("active session ttl");
        server.revoke_grant("sess-1").expect("revoke grant");
        assert!(
            server.authorize_spec(&with_sess).is_err(),
            "revoked grant must fail closed"
        );

        // Unknown grant_id fails closed.
        let mut unknown = legacy;
        unknown.grant_id = Some("does-not-exist".into());
        assert!(server.authorize_spec(&unknown).is_err());
    }

    fn write_executable(path: &Path, body: &str) {
        fs::write(path, body).expect("write executable");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }

    #[test]
    fn process_spec_uses_exact_canonical_resolved_program_bound_in_capability_and_workflow_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_a = dir.path().join("bin_a");
        let bin_b = dir.path().join("bin_b");
        fs::create_dir_all(&bin_a).expect("mkdir bin_a");
        fs::create_dir_all(&bin_b).expect("mkdir bin_b");
        let tool_a = bin_a.join("tool");
        let tool_b = bin_b.join("tool");
        write_executable(&tool_a, "#!/bin/sh\nprintf from-a\n");
        write_executable(&tool_b, "#!/bin/sh\nprintf from-b\n");

        let canonical_a = fs::canonicalize(&tool_a).expect("canonical bin_a/tool");
        let config = HostConfig {
            controlled_path: bin_a.to_string_lossy().into_owned(),
            ..HostConfig::default()
        };
        let (server, _token) = ScriptHostServer::bind(config).expect("bind");

        // Even if untrusted spec.env["PATH"] points to bin_b, resolution uses ONLY controlled_path.
        let mut spec = ScriptSpec::new("tool");
        spec.env
            .insert("PATH".into(), bin_b.to_string_lossy().into_owned());

        let authorized = server.authorize_spec(&spec).expect("authorize bare tool");
        assert!(authorized.resolved_program.is_absolute());
        assert_eq!(authorized.resolved_program, canonical_a);
        assert_eq!(
            authorized.request.capability.parameters["program"],
            canonical_a.to_string_lossy().as_ref()
        );

        let process = crate::helpers::build_process_spec(&spec, &authorized);
        assert!(process.program.is_absolute());
        assert_eq!(process.program, authorized.resolved_program);
        assert_eq!(
            process.program.to_string_lossy().as_ref(),
            authorized.request.capability.parameters["program"]
                .as_str()
                .expect("program param")
        );

        // Comparing against bin_b proves workflow_hash binds the resolved program path & bytes.
        let mut spec_b = ScriptSpec::new(tool_b.to_string_lossy().into_owned());
        spec_b
            .env
            .insert("PATH".into(), bin_b.to_string_lossy().into_owned());
        let authorized_b = server
            .build_authorized_execution(&spec_b)
            .expect("build spec_b");
        assert_ne!(
            authorized.request.workflow_hash,
            authorized_b.request.workflow_hash
        );
    }

    #[test]
    fn relative_nonexistent_directory_and_non_executable_programs_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let non_exec = dir.path().join("plain.sh");
        fs::write(&non_exec, "#!/bin/sh\necho hi\n").expect("write non_exec");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod 644");

        let controlled = default_controlled_path();
        for bad in [
            "",
            "   ",
            "./tool",
            "../bin/sh",
            "bin/sh",
            ".",
            "..",
            "/definitely/missing/sparkflow-binary",
            "definitely-missing-sparkflow-binary",
            dir.path().to_str().expect("dir utf8"),
            non_exec.to_str().expect("non_exec utf8"),
        ] {
            let spec = ScriptSpec::new(bad);
            assert!(
                build_authorized_execution_spec_with_path(&spec, QUERY_TIMEOUT, &controlled)
                    .is_err(),
                "expected fail-closed rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn path_hijack_symlink_retarget_and_binary_replacement_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_a = dir.path().join("bin_a");
        let bin_b = dir.path().join("bin_b");
        let link_dir = dir.path().join("links");
        fs::create_dir_all(&bin_a).expect("mkdir bin_a");
        fs::create_dir_all(&bin_b).expect("mkdir bin_b");
        fs::create_dir_all(&link_dir).expect("mkdir links");

        let tool_a = bin_a.join("tool");
        let tool_b = bin_b.join("tool");
        let link_tool = link_dir.join("tool");
        write_executable(&tool_a, "#!/bin/sh\nprintf bin-a\n");
        write_executable(&tool_b, "#!/bin/sh\nprintf bin-b\n");
        symlink(&tool_a, &link_tool).expect("symlink to tool_a");

        let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");
        let mut granted_spec = ScriptSpec::new(link_tool.to_string_lossy().into_owned());
        server
            .grant_scoped_trust("g-program", &granted_spec)
            .expect("grant scoped trust");
        granted_spec.grant_id = Some("g-program".into());

        // Initially resolves to canonical bin_a/tool and authorizes cleanly.
        let authorized = server
            .authorize_spec(&granted_spec)
            .expect("authorized for bin_a/tool");
        assert_eq!(
            authorized.resolved_program,
            fs::canonicalize(&tool_a).expect("canonical a")
        );

        // Retargeting the symlink to bin_b/tool changes canonical resolved_program -> fails closed.
        fs::remove_file(&link_tool).expect("rm link");
        symlink(&tool_b, &link_tool).expect("symlink to tool_b");
        assert!(
            server.authorize_spec(&granted_spec).is_err(),
            "retargeted symlink must invalidate prior grant"
        );

        // Restore symlink to bin_a/tool, then replace bin_a/tool contents in-place -> fails closed.
        fs::remove_file(&link_tool).expect("rm link");
        symlink(&tool_a, &link_tool).expect("restore symlink");
        server
            .authorize_spec(&granted_spec)
            .expect("restored bin_a/tool matches grant again");

        write_executable(&tool_a, "#!/bin/sh\nprintf hijacked\n");
        assert!(
            server.authorize_spec(&granted_spec).is_err(),
            "in-place binary substitution must invalidate prior grant"
        );
    }

    #[test]
    fn compute_program_digest_rejects_symlink_via_nofollow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real_tool");
        let link = dir.path().join("link_tool");
        write_executable(&real, "#!/bin/sh\necho ok\n");
        symlink(&real, &link).expect("symlink");

        let real_digest = compute_program_digest(&real).expect("real file hashes");
        assert_eq!(real_digest, sha256_hex(b"#!/bin/sh\necho ok\n"));
        let err =
            compute_program_digest(&link).expect_err("symlink must be rejected by O_NOFOLLOW");
        assert!(err.to_string().contains("symlink"));
    }

    #[test]
    fn compute_program_digest_fails_closed_on_unreadable_execute_only_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exec_only = dir.path().join("exec_only");
        fs::write(&exec_only, "#!/bin/sh\necho secret\n").expect("write exec_only");
        fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o111)).expect("chmod 111");

        let digest_res = compute_program_digest(&exec_only);
        let auth_res = build_authorized_execution_spec_with_path(
            &ScriptSpec::new(exec_only.to_string_lossy().into_owned()),
            QUERY_TIMEOUT,
            &default_controlled_path(),
        );
        let _ = fs::set_permissions(&exec_only, fs::Permissions::from_mode(0o755));

        assert!(digest_res.is_err(), "0o111 executable must fail closed");
        assert!(
            auth_res.is_err(),
            "authorization of unreadable 0o111 executable must fail closed"
        );
    }

    #[test]
    fn compute_program_digest_streams_full_five_mib_file_detecting_middle_mutation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("large_tool");
        let mut payload = vec![b'A'; 5 * 1024 * 1024];
        fs::write(&bin, &payload).expect("write 5 MiB binary");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod 755");

        let digest_v1 = compute_program_digest(&bin).expect("hash 5 MiB v1");
        assert!(is_sha256_hex(&digest_v1));
        assert_eq!(digest_v1, hex::encode(Sha256::digest(&payload)));

        payload[2_621_440] ^= 0x01;
        fs::write(&bin, &payload).expect("write mutated 5 MiB binary");
        let digest_v2 = compute_program_digest(&bin).expect("hash 5 MiB v2");
        assert_eq!(digest_v2, hex::encode(Sha256::digest(&payload)));
        assert_ne!(
            digest_v1, digest_v2,
            "1-byte mid-file change must alter digest"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_bare_and_bin_shells_resolve_strictly_under_sip_bin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake_bin = dir.path().join("fake_bin");
        fs::create_dir_all(&fake_bin).expect("mkdir fake_bin");
        write_executable(&fake_bin.join("sh"), "#!/bin/sh\necho hijacked\n");
        write_executable(&fake_bin.join("bash"), "#!/bin/sh\necho hijacked\n");

        let poisoned_path = format!(
            "{}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            fake_bin.display()
        );
        for (prog, expected) in [
            ("sh", Path::new("/bin/sh")),
            ("/bin/sh", Path::new("/bin/sh")),
            ("bash", Path::new("/bin/bash")),
            ("/bin/bash", Path::new("/bin/bash")),
        ] {
            let resolved =
                resolve_controlled_program(prog, &poisoned_path).expect("resolve SIP shell");
            assert!(
                resolved.starts_with("/bin"),
                "`{prog}` must resolve strictly under /bin/, got {}",
                resolved.display()
            );
            assert_eq!(resolved, expected);
        }
    }
}
