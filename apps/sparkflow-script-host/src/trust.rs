//! Cryptographic trust binding and OS file-identity verification for
//! `sparkflow-script-host`.
//!
//! Every script execution request is bound to canonical SHA-256 digests and OS
//! file identities (`(dev, ino)` on Unix, `(volume_serial, file_index)` on
//! Windows) of the resolved interpreter and script file, static environment,
//! effect classification, dependency lock file/digest, signer, canonical
//! capability parameters, exact resource scope, and explicit policy version.
//! Any mutation to any field of the trust tuple invalidates grant reuse
//! fail-closed.

use super::helpers::{script_resource, validate_and_strip_local_path};
use super::sha256::sha256_hex;
use super::{HostError, ScriptSpec};
use serde::Serialize;
use sparkflow_core_capability::{
    AuthorizationRequest, Capability, CapabilityBroker, EffectClass, Policy, ResourceScope,
    Signature, TrustBinding,
};
use sparkflow_script_runtime::{
    FileIdentity, VerifiedFile, open_nofollow_readonly, open_verified_file,
    try_default_controlled_path,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const SCRIPT_EXECUTE_CAPABILITY: &str = "script.execute";
pub const DEFAULT_LOCAL_SIGNER: &str = "sparkflow.script-host.local";
pub const DEFAULT_POLICY_VERSION: &str = "sparkflow.script-host.policy.v1";

const WORKFLOW_SCHEMA: &str = "sparkflow.script-host.workflow.v2";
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
/// executable path, OS file identities, and held read-only file handles kept
/// alive until spawn completes.
#[derive(Clone, Debug)]
pub struct AuthorizedExecutionSpec {
    pub request: AuthorizationRequest,
    pub resolved_program: PathBuf,
    pub program_digest: String,
    pub program_identity: FileIdentity,
    pub verified_program_file: Arc<fs::File>,
    pub script_path: Option<PathBuf>,
    pub script_digest: String,
    pub script_identity: Option<FileIdentity>,
    pub verified_script_file: Option<Arc<fs::File>>,
    pub args_env_digest: String,
}

#[derive(Serialize)]
struct CanonicalWorkflowDoc<'a> {
    args: &'a [String],
    batch: bool,
    cross_boundary_write: bool,
    effect: EffectClass,
    env_entries_sha256: &'a str,
    env_keys: Vec<&'a str>,
    program: &'a str,
    program_digest: &'a str,
    program_digest_source: &'static str,
    program_identity: FileIdentity,
    schema: &'static str,
    script_digest_source: &'static str,
    script_identity: Option<FileIdentity>,
    script_path: Option<&'a str>,
    script_sha256: &'a str,
    sensitive: bool,
}

#[derive(Serialize)]
struct UnlockedDependencyDoc<'a> {
    kind: &'static str,
    program: &'a str,
    script_sha256: &'a str,
}

/// Computes the canonical `AuthorizedExecutionSpec` binding all trust
/// dimensions and returning the single canonical executable path and held
/// verified file handles that MUST be enforced at spawn time.
pub fn build_authorized_execution_spec(
    spec: &ScriptSpec,
    default_timeout: Duration,
) -> Result<AuthorizedExecutionSpec, HostError> {
    let controlled_path = try_default_controlled_path()
        .map_err(|error| HostError::CapabilityDenied(error.to_string()))?;
    build_authorized_execution_spec_with_path(spec, default_timeout, &controlled_path)
}

/// Computes the canonical `AuthorizedExecutionSpec` using an explicit
/// controlled PATH for bare command resolution. Omitted `spec.effect` defaults
/// to `EffectClass::Reversible` (non-pure, requiring an explicit grant).
pub fn build_authorized_execution_spec_with_path(
    spec: &ScriptSpec,
    default_timeout: Duration,
    controlled_path: &str,
) -> Result<AuthorizedExecutionSpec, HostError> {
    build_authorized_execution_spec_for_effect(
        spec,
        default_timeout,
        controlled_path,
        EffectClass::Reversible,
    )
}

/// Computes the canonical `AuthorizedExecutionSpec` with an explicit fallback
/// `EffectClass` when `spec.effect` is omitted by the caller.
pub(crate) fn build_authorized_execution_spec_for_effect(
    spec: &ScriptSpec,
    default_timeout: Duration,
    controlled_path: &str,
    default_effect: EffectClass,
) -> Result<AuthorizedExecutionSpec, HostError> {
    let resolved_program = resolve_controlled_program(&spec.program, controlled_path)?;
    let resolved_program_str = resolved_program
        .to_str()
        .ok_or_else(|| {
            HostError::CapabilityDenied("resolved script program path must be valid UTF-8".into())
        })?
        .to_owned();
    let verified_program = open_verified_program(&resolved_program)?;
    let script_path = discover_script_file(&spec.args)?;
    let script_target = verify_script_target(script_path.as_deref(), &spec.args)?;
    let script_path_str = script_target.path_str;
    let script_digest = script_target.digest;
    let digest_source = script_target.digest_source;
    let verified_script = script_target.verified;
    let script_identity = verified_script.as_ref().map(|file| file.identity);

    let env_keys: Vec<&str> = spec.env.keys().map(String::as_str).collect();
    let static_env: BTreeMap<&str, &str> = spec
        .env
        .iter()
        .filter(|(key, _)| key.as_str() != QUERY_ENV_KEY)
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let env_entries_sha256 = sha256_hex(&serde_json::to_vec(&static_env)?);
    let args_env_digest = sha256_hex(&serde_json::to_vec(&(&spec.args, &spec.query, &spec.env))?);

    let effect = spec.effect.unwrap_or(default_effect);

    let workflow_doc = CanonicalWorkflowDoc {
        args: &spec.args,
        batch: spec.batch,
        cross_boundary_write: spec.cross_boundary_write,
        effect,
        env_entries_sha256: &env_entries_sha256,
        env_keys,
        program: &resolved_program_str,
        program_digest: &verified_program.sha256,
        program_digest_source: "file",
        program_identity: verified_program.identity,
        schema: WORKFLOW_SCHEMA,
        script_digest_source: digest_source,
        script_identity,
        script_path: script_path_str.as_deref(),
        script_sha256: &script_digest,
        sensitive: spec.sensitive,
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
            "batch": spec.batch,
            "cross_boundary_write": spec.cross_boundary_write,
            "effect": effect,
            "program": resolved_program_str,
            "program_identity": verified_program.identity,
            "script_identity": script_identity,
            "script_path": script_path_str,
            "sensitive": spec.sensitive,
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
            effect,
            sensitive: spec.sensitive,
            batch: spec.batch,
            cross_boundary_write: spec.cross_boundary_write,
            workflow_hash,
            dependency_lock_hash,
            signer,
            policy_version,
        },
        resolved_program,
        program_digest: verified_program.sha256,
        program_identity: verified_program.identity,
        verified_program_file: verified_program.handle,
        script_path: verified_script.as_ref().map(|file| file.path.clone()),
        script_digest,
        script_identity,
        verified_script_file: verified_script.map(|file| file.handle),
        args_env_digest,
    })
}

/// Computes the canonical `AuthorizationRequest` binding all trust dimensions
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

fn strip_windows_ads_filename(raw: &str) -> &str {
    let trimmed = raw.trim();
    let has_sep = trimmed.contains(['/', '\\']);
    let file_name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let without_drive = if !has_sep
        && file_name.len() >= 2
        && file_name.as_bytes()[0].is_ascii_alphabetic()
        && file_name.as_bytes()[1] == b':'
    {
        &file_name[2..]
    } else {
        file_name
    };
    let base = without_drive.split(':').next().unwrap_or(without_drive);
    base.trim_end_matches(['.', ' '])
}

/// Returns `true` if `program` is `cmd` / `cmd.exe` or a Windows batch file
/// (`.bat` / `.cmd`), stripping any `:stream` ADS suffix fail-closed (`P1-1`, `P2-13`).
pub(crate) fn is_forbidden_windows_shell_or_batch_program(program: &str) -> bool {
    let base_name = strip_windows_ads_filename(program);
    if base_name.eq_ignore_ascii_case("cmd") || base_name.eq_ignore_ascii_case("cmd.exe") {
        return true;
    }
    Path::new(base_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

/// Returns `true` if `path` uses a forbidden Windows batch extension (`.bat` / `.cmd`),
/// stripping any `:stream` ADS suffix fail-closed (`P1-1`).
pub(crate) fn is_forbidden_batch_script(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let base_name = strip_windows_ads_filename(&raw);
    Path::new(base_name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

/// Resolves `program` once against `controlled_path` (never the ambient process
/// `PATH` or untrusted request `env["PATH"]`), canonicalizes it, and verifies
/// it is an existing regular executable file. Relative paths, UNC/device paths,
/// Windows batch/cmd interpreters, and unresolved binaries fail closed.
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
    if is_forbidden_windows_shell_or_batch_program(program) {
        return Err(denied(format!(
            "Windows cmd.exe and batch interpreters/scripts (`{program}`) are forbidden"
        )));
    }
    validate_and_strip_local_path(program).map_err(denied)?;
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
        #[cfg(windows)]
        if Path::new(program).extension().is_none() {
            for ext in ["exe", "com"] {
                if let Some(canonical) =
                    try_resolve_candidate(&dir.join(format!("{program}.{ext}")))?
                {
                    return Ok(canonical);
                }
            }
        }
    }
    Err(denied(format!(
        "script program `{program}` not found in controlled PATH"
    )))
}

fn is_executable_metadata(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn try_resolve_candidate(candidate: &Path) -> Result<Option<PathBuf>, HostError> {
    let Ok(meta) = fs::metadata(candidate) else {
        return Ok(None);
    };
    if !is_executable_metadata(&meta) {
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
    let Some(path_str) = path.to_str() else {
        return Err(denied("resolved script program path must be valid UTF-8"));
    };
    validate_and_strip_local_path(path_str).map_err(denied)?;
    if is_forbidden_windows_shell_or_batch_program(path_str) {
        return Err(denied(format!(
            "resolved Windows cmd.exe or batch executable `{path_str}` is forbidden"
        )));
    }
    let meta = fs::metadata(path).map_err(|e| {
        denied(format!(
            "resolved script program `{}` is not accessible: {e}",
            path.display()
        ))
    })?;
    if !is_executable_metadata(&meta) {
        return Err(denied(format!(
            "resolved script program `{}` is not a regular executable file",
            path.display()
        )));
    }
    Ok(())
}

fn is_symlink_loop_error(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

fn open_verified_program(path: &Path) -> Result<VerifiedFile, HostError> {
    match open_verified_file(path, true, MAX_PROGRAM_DIGEST_BYTES) {
        Ok(verified) => Ok(verified),
        Err(error) if is_symlink_loop_error(&error) => {
            Err(denied(format!("program `{}` is a symlink", path.display())))
        }
        Err(error) => Err(denied(format!(
            "verify `{}` failed: {error}",
            path.display()
        ))),
    }
}

#[cfg(all(test, unix))]
fn compute_program_digest(path: &Path) -> Result<String, HostError> {
    open_verified_program(path).map(|verified| verified.sha256)
}

fn is_inline_code_flag(arg: &str) -> bool {
    matches!(arg, "-c" | "-e" | "--eval")
        || arg.eq_ignore_ascii_case("-command")
        || arg.eq_ignore_ascii_case("-encodedcommand")
}

fn has_uri_scheme(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once("://") else {
        return false;
    };
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn path_exists_any(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok() || fs::metadata(path).is_ok()
}

fn is_clock_or_numeric_colon_token(value: &str) -> bool {
    !value.is_empty()
        && value.contains(':')
        && value
            .split(':')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn reject_forbidden_positional_arg(
    trimmed: &str,
    plugin_root: Option<&Path>,
    is_script_slot: bool,
) -> Result<(), HostError> {
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return Ok(());
    }
    // 1. UNC, Win32/NT device, mixed-slash UNC, or root-relative (`\...`) prefixes.
    if bytes[0] == b'\\'
        || (bytes.len() >= 2 && bytes[0] == b'/' && matches!(bytes[1], b'/' | b'\\'))
        || trimmed.starts_with("/??/")
        || trimmed.starts_with(r"/??\")
    {
        validate_and_strip_local_path(trimmed).map_err(denied)?;
        return Ok(());
    }
    // 2. Windows drive prefix (`[A-Za-z]:`) — rejects drive-relative (`C:run.py`, `C:`)
    //    and NTFS ADS (`C:\dir\run.py:evil`, `C:/dir/run.py:$DATA`) while allowing
    //    clean local drive paths such as `C:/Users/dev` and `C:\Users\dev\run.py`.
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        validate_and_strip_local_path(trimmed).map_err(denied)?;
        return Ok(());
    }
    // 3. Non-drive NTFS ADS (including extensionless relative `run:evil`) while preserving
    //    benign URLs (`https://...`, `http://...`) and non-path query args (`12:30`, `key:value`).
    if trimmed.contains(':') {
        if trimmed.to_ascii_uppercase().ends_with(":$DATA")
            || trimmed.starts_with(':')
            || trimmed.ends_with(':')
        {
            return Err(denied("Windows NTFS alternate data streams are forbidden"));
        }
        if !has_uri_scheme(trimmed) {
            if trimmed.contains("::") || trimmed.contains(['/', '\\']) {
                return Err(denied("Windows NTFS alternate data streams are forbidden"));
            }
            if let Some((before, after)) = trimmed.split_once(':') {
                let exists_in_cwd_or_root = !before.is_empty()
                    && (path_exists_any(Path::new(before))
                        || path_exists_any(Path::new(trimmed))
                        || plugin_root.is_some_and(|root| {
                            path_exists_any(&root.join(before))
                                || path_exists_any(&root.join(trimmed))
                        }));
                let has_ads_syntax = before.contains('.')
                    || after.contains('$')
                    || (after.contains(':') && !is_clock_or_numeric_colon_token(trimmed))
                    || (is_script_slot && !is_clock_or_numeric_colon_token(trimmed));
                if exists_in_cwd_or_root || has_ads_syntax {
                    return Err(denied("Windows NTFS alternate data streams are forbidden"));
                }
            }
        }
    }
    Ok(())
}

fn discover_script_file(args: &[String]) -> Result<Option<PathBuf>, HostError> {
    let mut index = 0;
    let mut after_double_dash = false;
    let mut saw_inline_code = false;
    let mut discovered: Option<PathBuf> = None;
    while index < args.len() {
        let arg = &args[index];
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                index += 1;
                continue;
            }
            if is_inline_code_flag(arg) {
                saw_inline_code = true;
                index += 2;
                continue;
            }
            if arg.starts_with('-') {
                index += 1;
                continue;
            }
        }
        if !arg.is_empty() && !arg.contains('\0') {
            let trimmed = arg.trim();
            if !trimmed.is_empty() {
                if is_forbidden_batch_script(Path::new(trimmed))
                    || (arg != trimmed && is_forbidden_batch_script(Path::new(arg)))
                {
                    return Err(denied(format!("Windows batch script `{arg}` is forbidden")));
                }
                let plugin_root = discovered.as_deref().and_then(Path::parent);
                let is_script_slot = discovered.is_none() && !saw_inline_code;
                reject_forbidden_positional_arg(trimmed, plugin_root, is_script_slot)?;
                if arg != trimmed {
                    let is_local_file_arg = path_exists_any(Path::new(arg))
                        || path_exists_any(Path::new(trimmed))
                        || plugin_root.is_some_and(|root| {
                            path_exists_any(&root.join(arg)) || path_exists_any(&root.join(trimmed))
                        })
                        || trimmed.contains(['/', '\\'])
                        || Path::new(trimmed).is_absolute();
                    if is_local_file_arg {
                        return Err(denied(format!(
                            "local file path argument `{arg}` must not contain leading or trailing whitespace"
                        )));
                    }
                }
                if discovered.is_none()
                    && !saw_inline_code
                    && arg == trimmed
                    && validate_and_strip_local_path(arg).is_ok()
                    && let Ok(meta) = fs::metadata(arg)
                    && meta.is_file()
                    && let Ok(canonical) = fs::canonicalize(arg)
                {
                    discovered = Some(canonical);
                }
            }
        }
        index += 1;
    }
    Ok(discovered)
}

struct VerifiedScriptTarget {
    path_str: Option<String>,
    digest: String,
    digest_source: &'static str,
    verified: Option<VerifiedFile>,
}

fn verify_script_target(
    script_path: Option<&Path>,
    args: &[String],
) -> Result<VerifiedScriptTarget, HostError> {
    let args_digest =
        || -> Result<String, HostError> { Ok(sha256_hex(&serde_json::to_vec(args)?)) };
    let Some(path) = script_path else {
        return Ok(VerifiedScriptTarget {
            path_str: None,
            digest: args_digest()?,
            digest_source: "args",
            verified: None,
        });
    };
    let path_str = path.to_string_lossy().into_owned();
    validate_and_strip_local_path(&path_str).map_err(denied)?;
    if is_forbidden_batch_script(path) {
        return Err(denied(format!(
            "Windows batch script `{path_str}` is forbidden"
        )));
    }
    match open_verified_file(path, false, MAX_SCRIPT_FILE_BYTES) {
        Ok(verified) => {
            let digest = verified.sha256.clone();
            Ok(VerifiedScriptTarget {
                path_str: Some(path_str),
                digest,
                digest_source: "file",
                verified: Some(verified),
            })
        }
        Err(error) if error.kind() == ErrorKind::InvalidData => Err(denied(error.to_string())),
        Err(error) if is_symlink_loop_error(&error) => {
            Err(denied("script file must be a regular non-symlink file"))
        }
        Err(_) => Ok(VerifiedScriptTarget {
            path_str: Some(path_str),
            digest: args_digest()?,
            digest_source: "args",
            verified: None,
        }),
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
    let file = if forbid_symlink {
        match open_nofollow_readonly(path) {
            Ok(file) => file,
            Err(error) if is_symlink_loop_error(&error) => {
                return Err(denied("file must be a regular non-symlink file"));
            }
            Err(error) => return Err(HostError::Io(error)),
        }
    } else {
        fs::OpenOptions::new().read(true).open(path)?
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

#[cfg(all(test, unix))]
#[path = "trust_tests.rs"]
mod tests;
