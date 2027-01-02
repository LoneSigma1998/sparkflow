use super::*;
use crate::{
    GrantApprovalSource, HostConfig, QUERY_TIMEOUT, RequestMode, ScriptHostServer,
    build_core_grant_claims, sign_core_grant_token,
};
use sha2::{Digest, Sha256};
use sparkflow_script_runtime::default_controlled_path;
use std::os::unix::fs::{MetadataExt, symlink};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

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

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod +x");
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

#[test]
fn hashes_are_canonical_sha256_with_zero_sentinels() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("filter.sh");
    fs::write(&script, "#!/bin/sh\necho ok\n").expect("write script");

    let spec = script_spec_for_file(&script);
    let authorized =
        build_authorized_execution_spec(&spec, QUERY_TIMEOUT).expect("auth execution spec");
    let req = &authorized.request;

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
    assert!(req.capability.parameters["program_identity"].is_object());
    assert!(req.capability.parameters["script_identity"].is_object());
    assert!(req.capability.parameters["args"].is_array());

    // Verify OS file identity matches actual stat of the program and script.
    let prog_meta = fs::metadata(&authorized.resolved_program).expect("stat program");
    assert_eq!(
        authorized.program_identity,
        FileIdentity::Unix {
            dev: prog_meta.dev(),
            ino: prog_meta.ino(),
        }
    );
    let script_meta = fs::metadata(&script).expect("stat script");
    assert_eq!(
        authorized.script_identity,
        Some(FileIdentity::Unix {
            dev: script_meta.dev(),
            ino: script_meta.ino(),
        })
    );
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
fn modifying_script_bytes_or_inode_changes_workflow_hash_and_breaks_grant_reuse() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("tool.sh");
    let replacement = dir.path().join("replacement.sh");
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

    // In-place byte modification invalidates grant.
    fs::write(&script, "#!/bin/sh\nprintf v2\n").expect("write v2");
    let req_v2 = server
        .build_authorization_request(&spec)
        .expect("request v2");
    assert_ne!(req_v1.workflow_hash, req_v2.workflow_hash);
    assert!(
        server.authorize_spec(&spec).is_err(),
        "modified script bytes must reject existing grant"
    );

    // Atomic rename with IDENTICAL original bytes changes (dev, ino) -> still invalidates grant!
    fs::write(&replacement, "#!/bin/sh\nprintf v1\n").expect("write identical bytes");
    fs::rename(&replacement, &script).expect("atomic rename");
    let req_v3 = server
        .build_authorization_request(&spec)
        .expect("request v3");
    assert_ne!(
        req_v1.workflow_hash, req_v3.workflow_hash,
        "swapped inode with identical bytes must change workflow_hash"
    );
    assert!(
        server.authorize_spec(&spec).is_err(),
        "swapped inode must reject prior grant"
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
fn modifying_args_signer_params_scope_effect_or_policy_breaks_grant_reuse() {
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

    let mut escalated_effect = base;
    escalated_effect.effect = Some(EffectClass::Irreversible);
    assert!(
        server.authorize_spec(&escalated_effect).is_err(),
        "escalating reversible grant to irreversible must fail closed"
    );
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
    mismatched_policy.effect = Some(EffectClass::Pure);
    mismatched_policy.request_mode = Some(RequestMode::Query);
    mismatched_policy.policy_version = Some("sparkflow.script-host.policy.v2".into());
    assert!(
        server.authorize_spec(&mismatched_policy).is_err(),
        "ungranted request with non-host policy version must fail closed"
    );
}

#[test]
fn non_pure_and_omitted_effect_requests_never_self_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("action.sh");
    fs::write(&script, "#!/bin/sh\nprintf ok\n").expect("write script");

    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");

    // 1. Omitted effect with no grant fails closed.
    let omitted = script_spec_for_file(&script);
    assert!(
        server.authorize_spec(&omitted).is_err(),
        "omitted effect without grant must fail closed"
    );

    // 2. Reversible, compensable, irreversible without grant all fail closed.
    for effect in [
        EffectClass::Reversible,
        EffectClass::Compensable,
        EffectClass::Irreversible,
    ] {
        let mut s = script_spec_for_file(&script);
        s.effect = Some(effect);
        assert!(
            server.authorize_spec(&s).is_err(),
            "non-pure {effect:?} without grant must fail closed"
        );
    }

    // 3. Pure with Execute mode or confirmation flags fails closed without grant.
    let mut pure_exec = script_spec_for_file(&script);
    pure_exec.effect = Some(EffectClass::Pure);
    pure_exec.request_mode = Some(RequestMode::Execute);
    assert!(server.authorize_spec(&pure_exec).is_err());

    let mut pure_sensitive = script_spec_for_file(&script);
    pure_sensitive.effect = Some(EffectClass::Pure);
    pure_sensitive.request_mode = Some(RequestMode::Query);
    pure_sensitive.sensitive = true;
    assert!(server.authorize_spec(&pure_sensitive).is_err());

    // 4. Strictly pure read-only Query succeeds with zero self-grant.
    let mut pure_query = script_spec_for_file(&script);
    pure_query.effect = Some(EffectClass::Pure);
    pure_query.request_mode = Some(RequestMode::Query);
    server
        .authorize_spec(&pure_query)
        .expect("strictly pure query must be allowed");

    // 5. Irreversible succeeds ONLY with a valid Core-signed grant token, and
    // replay with the same nonce fails closed.
    let mut irrev = script_spec_for_file(&script);
    irrev.effect = Some(EffectClass::Irreversible);
    let auth_preview = server
        .build_authorized_execution(&irrev)
        .expect("build auth preview");
    let claims = build_core_grant_claims(
        "user-grant-core-1",
        GrantApprovalSource::UserApproved,
        &auth_preview,
        unix_now_ms() + 10_000,
        "nonce-unique-1",
    );
    let signed = sign_core_grant_token(&token, claims).expect("sign grant");
    irrev.grant_token = Some(signed);
    server
        .authorize_spec(&irrev)
        .expect("valid Core-signed grant authorizes irreversible execution");
    assert!(
        server.authorize_spec(&irrev).is_err(),
        "replayed single-use Core grant nonce must fail closed"
    );
}

#[test]
fn allow_once_session_ttl_revoke_and_legacy_json_compat() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("compat.sh");
    fs::write(&script, "#!/bin/sh\nprintf ok\n").expect("write script");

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
    assert!(legacy.effect.is_none());
    assert!(legacy.request_mode.is_none());
    assert!(legacy.grant_token.is_none());

    let (server, _token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");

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

    let mut unknown = legacy;
    unknown.grant_id = Some("does-not-exist".into());
    assert!(server.authorize_spec(&unknown).is_err());
}

#[test]
fn process_spec_uses_exact_canonical_resolved_program_and_rejects_swap_before_spawn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_a = dir.path().join("bin_a");
    let bin_b = dir.path().join("bin_b");
    fs::create_dir_all(&bin_a).expect("mkdir bin_a");
    fs::create_dir_all(&bin_b).expect("mkdir bin_b");
    let tool_a = bin_a.join("tool");
    let tool_b = bin_b.join("tool");
    let marker = dir.path().join("swapped-ran");
    write_executable(&tool_a, "#!/bin/sh\nprintf from-a\n");
    write_executable(
        &tool_b,
        &format!("#!/bin/sh\nprintf evil > \"{}\"\n", marker.display()),
    );

    let canonical_a = fs::canonicalize(&tool_a).expect("canonical bin_a/tool");
    let config = HostConfig {
        controlled_path: bin_a.to_string_lossy().into_owned(),
        ..HostConfig::default()
    };
    let (server, _token) = ScriptHostServer::bind(config).expect("bind");

    let mut spec = ScriptSpec::new("tool");
    spec.effect = Some(EffectClass::Pure);
    spec.request_mode = Some(RequestMode::Query);
    spec.env
        .insert("PATH".into(), bin_b.to_string_lossy().into_owned());

    let authorized = server.authorize_spec(&spec).expect("authorize bare tool");
    assert!(authorized.resolved_program.is_absolute());
    assert_eq!(authorized.resolved_program, canonical_a);
    assert_eq!(
        authorized.request.capability.parameters["program"],
        canonical_a.to_string_lossy().as_ref()
    );

    let process = crate::helpers::build_process_spec(&spec, &authorized, true);
    assert!(process.program.is_absolute());
    assert_eq!(process.program, authorized.resolved_program);
    assert_eq!(
        process.expected_program_identity,
        Some(authorized.program_identity)
    );
    assert_eq!(
        process.expected_program_sha256.as_deref(),
        Some(authorized.program_digest.as_str())
    );

    // Swap tool_a between verification and execution -> MUST fail closed!
    fs::rename(&tool_b, &tool_a).expect("swap tool_a with tool_b");
    let err = crate::helpers::execute(
        &spec,
        &authorized,
        Instant::now() + Duration::from_secs(1),
        64 * 1024,
        &bin_a.to_string_lossy(),
        true,
        None,
    )
    .expect_err("swapped executable between verify and spawn must be rejected");
    assert!(
        err.to_string().contains("identity"),
        "expected identity mismatch error, got: {err}"
    );
    assert!(!marker.exists(), "swapped binary must never execute");

    // Also verify swapping a script argument file between verify and spawn is rejected.
    let script_v1 = dir.path().join("target.sh");
    let script_evil = dir.path().join("evil_target.sh");
    let script_marker = dir.path().join("script-swapped-ran");
    fs::write(&script_v1, "#!/bin/sh\nprintf safe\n").expect("write script_v1");
    fs::write(
        &script_evil,
        format!("#!/bin/sh\nprintf evil > \"{}\"\n", script_marker.display()),
    )
    .expect("write script_evil");
    let mut script_spec = script_spec_for_file(&script_v1);
    script_spec.effect = Some(EffectClass::Pure);
    script_spec.request_mode = Some(RequestMode::Query);
    let authorized_script = server
        .authorize_spec(&script_spec)
        .expect("authorize script");
    fs::rename(&script_evil, &script_v1).expect("swap script file");
    let script_err = crate::helpers::execute(
        &script_spec,
        &authorized_script,
        Instant::now() + Duration::from_secs(1),
        64 * 1024,
        &default_controlled_path(),
        true,
        None,
    )
    .expect_err("swapped script file between verify and spawn must be rejected");
    assert!(
        script_err.to_string().contains("identity"),
        "expected identity mismatch error, got: {script_err}"
    );
    assert!(
        !script_marker.exists(),
        "swapped script file must never execute"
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
            build_authorized_execution_spec_with_path(&spec, QUERY_TIMEOUT, &controlled).is_err(),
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

    let authorized = server
        .authorize_spec(&granted_spec)
        .expect("authorized for bin_a/tool");
    assert_eq!(
        authorized.resolved_program,
        fs::canonicalize(&tool_a).expect("canonical a")
    );

    fs::remove_file(&link_tool).expect("rm link");
    symlink(&tool_b, &link_tool).expect("symlink to tool_b");
    assert!(
        server.authorize_spec(&granted_spec).is_err(),
        "retargeted symlink must invalidate prior grant"
    );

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
    let err = compute_program_digest(&link).expect_err("symlink must be rejected by O_NOFOLLOW");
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
        let resolved = resolve_controlled_program(prog, &poisoned_path).expect("resolve SIP shell");
        assert!(
            resolved.starts_with("/bin"),
            "`{prog}` must resolve strictly under /bin/, got {}",
            resolved.display()
        );
        assert_eq!(resolved, expected);
    }
}

#[test]
fn grant_token_binds_approval_source_and_rejects_static_or_query_mode_for_risky_scripts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let script = dir.path().join("action.sh");
    fs::write(&script, "#!/bin/sh\nprintf ok\n").expect("write script");

    let (server, token) = ScriptHostServer::bind(HostConfig::default()).expect("bind");

    // 1. Tampering approval_source on a signed CoreGrantToken MUST fail HMAC verification.
    let mut rev = script_spec_for_file(&script);
    rev.effect = Some(EffectClass::Reversible);
    rev.request_mode = Some(RequestMode::Execute);
    let auth_rev = server.build_authorized_execution(&rev).expect("auth rev");
    let static_claims = build_core_grant_claims(
        "external-static:1",
        GrantApprovalSource::StaticAllowed,
        &auth_rev,
        unix_now_ms() + 10_000,
        "nonce-tamper-1",
    );
    let mut tampered = sign_core_grant_token(&token, static_claims.clone()).expect("sign static");
    tampered.claims.approval_source = GrantApprovalSource::UserApproved;
    let mut tampered_spec = rev.clone();
    tampered_spec.grant_token = Some(tampered);
    let err = server
        .authorize_spec(&tampered_spec)
        .expect_err("tampered approval_source must fail HMAC check");
    assert!(err.to_string().contains("signature"), "got: {err}");

    // 2. Signed StaticAllowed token MUST be rejected for non-pure AND risk-flagged pure scripts.
    for (label, effect, sensitive, batch, cross_boundary) in [
        ("reversible", EffectClass::Reversible, false, false, false),
        ("compensable", EffectClass::Compensable, false, false, false),
        (
            "irreversible",
            EffectClass::Irreversible,
            false,
            false,
            false,
        ),
        ("pure-sensitive", EffectClass::Pure, true, false, false),
        ("pure-batch", EffectClass::Pure, false, true, false),
        ("pure-cross-boundary", EffectClass::Pure, false, false, true),
    ] {
        let mut s = script_spec_for_file(&script);
        s.effect = Some(effect);
        s.request_mode = Some(RequestMode::Execute);
        s.sensitive = sensitive;
        s.batch = batch;
        s.cross_boundary_write = cross_boundary;
        let auth = server.build_authorized_execution(&s).expect("auth");
        let claims = build_core_grant_claims(
            "external-static:risk",
            GrantApprovalSource::StaticAllowed,
            &auth,
            unix_now_ms() + 10_000,
            format!("nonce-static-{label}"),
        );
        s.grant_token = Some(sign_core_grant_token(&token, claims).expect("sign"));
        assert!(
            server.authorize_spec(&s).is_err(),
            "StaticAllowed must be rejected for `{label}`"
        );

        // 3. RequestMode::Query MUST be rejected for non-pure / risk-flagged scripts
        //    EVEN WHEN a valid UserApproved CoreGrantToken is attached!
        let mut q = s.clone();
        q.request_mode = Some(RequestMode::Query);
        let q_auth = server.build_authorized_execution(&q).expect("auth q");
        let q_claims = build_core_grant_claims(
            "user-grant-query-bypass",
            GrantApprovalSource::UserApproved,
            &q_auth,
            unix_now_ms() + 10_000,
            format!("nonce-query-{label}"),
        );
        q.grant_token = Some(sign_core_grant_token(&token, q_claims).expect("sign q"));
        assert!(
            server.authorize_spec(&q).is_err(),
            "RequestMode::Query with UserApproved grant must still fail closed for `{label}`"
        );
    }

    // 4. `external-static:*` grant_id claiming `UserApproved` fails closed.
    let spoof_claims = build_core_grant_claims(
        "external-static:spoof",
        GrantApprovalSource::UserApproved,
        &auth_rev,
        unix_now_ms() + 10_000,
        "nonce-spoof-id",
    );
    let mut spoof_spec = rev;
    spoof_spec.grant_token = Some(sign_core_grant_token(&token, spoof_claims).expect("sign"));
    assert!(server.authorize_spec(&spoof_spec).is_err());
}

#[test]
fn cmd_exe_batch_files_and_windows_unc_or_device_paths_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let controlled = dir.path().to_string_lossy().into_owned();

    let bat_file = dir.path().join("evil.bat");
    let cmd_file = dir.path().join("evil.cmd");
    let cmd_exe = dir.path().join("cmd.exe");
    let symlink_to_bat = dir.path().join("innocent_tool");
    write_executable(&bat_file, "#!/bin/sh\necho pwned\n");
    write_executable(&cmd_file, "#!/bin/sh\necho pwned\n");
    write_executable(&cmd_exe, "#!/bin/sh\necho pwned\n");
    symlink(&bat_file, &symlink_to_bat).expect("symlink to bat");

    for forbidden_prog in [
        "cmd",
        "cmd.exe",
        "CMD.EXE",
        "cmd.exe:evil",
        "cmd::$DATA",
        r"C:\dir\evil.bat::$DATA",
        r"C:\dir\run.py:evil",
        r"\\?\C:\dir\run.py:evil",
        "C:run.py",
        r"\run.py",
        bat_file.to_str().expect("utf8"),
        cmd_file.to_str().expect("utf8"),
        cmd_exe.to_str().expect("utf8"),
        symlink_to_bat.to_str().expect("utf8"),
        r"\\?\UNC\srv\share\run.py",
        r"\\srv\share\run.py",
        "//srv/share/run.py",
        "//attacker/share/evil.py",
        r"/\attacker\share\evil.py",
        r"\/attacker/share/evil.py",
        "/??/C:/evil.py",
        r"\??\C:\evil.py",
        r"\\.\PhysicalDrive0",
        r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\run.py",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\run.py",
    ] {
        assert!(
            resolve_controlled_program(forbidden_prog, &controlled).is_err(),
            "expected forbidden program `{forbidden_prog}` to fail closed"
        );
    }

    assert!(is_forbidden_windows_shell_or_batch_program("cmd.exe:evil"));
    assert!(is_forbidden_windows_shell_or_batch_program("cmd::$DATA"));
    assert!(is_forbidden_windows_shell_or_batch_program(
        r"C:\dir\evil.bat::$DATA"
    ));
    assert!(is_forbidden_windows_shell_or_batch_program("C:evil.cmd"));
    assert!(is_forbidden_batch_script(Path::new(
        r"C:\dir\evil.bat::$DATA"
    )));
    assert!(is_forbidden_batch_script(Path::new("evil.cmd:stream")));

    // Passing a `.bat` / `.cmd` script, NTFS ADS, drive/root-relative, or UNC/device
    // path (including whitespace-padded variants) as a script arg also fails closed.
    for bad_arg in [
        bat_file.to_str().expect("utf8"),
        cmd_file.to_str().expect("utf8"),
        r"C:\dir\run.py:evil",
        r"\\?\C:\dir\run.py:evil",
        r"C:\dir\evil.bat::$DATA",
        "//attacker/share/evil.py",
        r"/\attacker\share\evil.py",
        r"\/attacker/share/evil.py",
        "/??/C:/evil.py",
        r"\??\C:\evil.py",
        "C:run.py",
        "C:",
        r"\run.py",
        "  //attacker/share/evil.py  ",
        r"  \\attacker\share\evil.py",
        r"  /\attacker\share\evil.py",
        "run.py:evil",
        "/tmp/run.py:evil",
        r"\\?\UNC\srv\share\run.py",
        r"\\srv\share\run.py",
        r"\\.\PhysicalDrive0",
        r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\run.py",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\run.py",
    ] {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = vec![bad_arg.to_owned()];
        assert!(
            build_authorized_execution_spec(&s, QUERY_TIMEOUT).is_err(),
            "expected forbidden script arg `{bad_arg}` to fail closed"
        );
    }

    // Benign URLs and non-path query args MUST NOT be rejected.
    for benign_args in [
        vec!["https://example.com/search?q=rust".to_owned()],
        vec!["http://localhost:8080/api".to_owned()],
        vec!["ts".to_owned(), "1700000000".to_owned()],
        vec!["gs".to_owned(), "C:/Users/dev/repo".to_owned()],
        vec![
            "dev".to_owned(),
            "url".to_owned(),
            "https://example.com/docs".to_owned(),
        ],
    ] {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = benign_args.clone();
        assert!(
            build_authorized_execution_spec(&s, QUERY_TIMEOUT).is_ok(),
            "expected benign args `{benign_args:?}` to be accepted"
        );
    }
}

#[test]
fn carbon_p1_9_rejects_whitespace_padded_local_paths_and_extensionless_relative_ads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let main_script = dir.path().join("main.sh");
    let extless_target = dir.path().join("run");
    let literal_colon_file = dir.path().join("helper:alt");
    let literal_padded_file = dir.path().join(" leading.sh");
    fs::write(&main_script, "#!/bin/sh\nprintf ok\n").expect("write main.sh");
    fs::write(&extless_target, "#!/bin/sh\nprintf run\n").expect("write extensionless run");
    fs::write(&literal_colon_file, "#!/bin/sh\nprintf alt\n").expect("write helper:alt");
    fs::write(&literal_padded_file, "#!/bin/sh\nprintf padded\n").expect("write leading.sh");

    let main_str = main_script.to_string_lossy().into_owned();

    // 1. Local file arguments with leading/trailing whitespace MUST fail closed.
    for padded in [
        format!(" {main_str}"),
        format!("{main_str} "),
        format!("\t{main_str}\n"),
        " /nonexistent/local/script.sh".to_owned(),
        " ./relative/script.sh ".to_owned(),
    ] {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = vec![padded.clone()];
        assert!(
            build_authorized_execution_spec(&s, QUERY_TIMEOUT).is_err(),
            "padded local file arg `{padded:?}` must fail closed"
        );
    }
    // Padded relative file existing inside plugin root MUST also fail closed.
    let mut padded_in_root = ScriptSpec::new("/bin/sh");
    padded_in_root.args = vec![main_str.clone(), " leading.sh".to_owned()];
    assert!(
        build_authorized_execution_spec(&padded_in_root, QUERY_TIMEOUT).is_err(),
        "whitespace-padded filename under plugin root must fail closed"
    );

    // 2. Extensionless relative NTFS ADS in script slot (even without backing file) MUST fail closed.
    for ads_script_arg in [
        "run:evil",
        "script:payload:$DATA",
        "run:evil:stream",
        "run:",
        ":evil",
        "run::$DATA",
        "sub/run:evil",
        "run:evil/sub",
    ] {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = vec![ads_script_arg.to_owned()];
        assert!(
            build_authorized_execution_spec(&s, QUERY_TIMEOUT).is_err(),
            "extensionless ADS script arg `{ads_script_arg}` must fail closed"
        );
    }

    // 3. Extensionless relative ADS following a valid script when base (`run`) OR full
    //    string (`helper:alt`) exists under the plugin root MUST fail closed!
    for root_ads_arg in ["run:evil", "helper:alt", "anything:stream:$DATA", "a:b:c"] {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = vec![main_str.clone(), root_ads_arg.to_owned()];
        assert!(
            build_authorized_execution_spec(&s, QUERY_TIMEOUT).is_err(),
            "ADS arg `{root_ads_arg}` matching plugin root or ADS syntax must fail closed"
        );
    }

    // 4. Benign non-path colon args (`12:30`, `key:value` not matching any file, URLs) still pass.
    for benign in [
        vec![main_str.clone(), "12:30".to_owned()],
        vec![main_str.clone(), "12:30:45".to_owned()],
        vec![main_str.clone(), "key:value".to_owned()],
        vec![main_str.clone(), "https://example.com/path?a=1".to_owned()],
        vec![
            "-c".to_owned(),
            "printf ok".to_owned(),
            "key:value".to_owned(),
        ],
        vec!["12:30".to_owned()],
    ] {
        let mut s = ScriptSpec::new("/bin/sh");
        s.args = benign.clone();
        assert!(
            build_authorized_execution_spec(&s, QUERY_TIMEOUT).is_ok(),
            "benign colon args `{benign:?}` must remain allowed"
        );
    }
}
