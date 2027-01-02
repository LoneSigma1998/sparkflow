//! WASM v2 `ApprovedGrantToken` minting (`P0-2`, `P1-1`) and Unix WASM host
//! peer authentication (`P1-9`, `#![forbid(unsafe_code)]`).
//!
//! Matches `apps/sparkflow-wasm-host/src/grant_token.rs` byte-for-byte:
//! - `token_version = 2`
//! - domain `b"sparkflow:approved-grant-token:v2\0"`
//! - binds all 19 v2 claims into HMAC-SHA256 keyed by the per-launch IPC session token
//! - derives `approval_source` strictly from `grant_id`: ONLY `"user_approved"`
//!   for `"user-grant-*"` (real `PermissionConfirm`), NEVER for `"external-static*"`.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
use std::io;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::plugins::plugin_integrity::decode_hex_32;

pub(crate) const APPROVED_GRANT_TOKEN_VERSION: u32 = 2;
pub(crate) const APPROVAL_SOURCE_USER_APPROVED: &str = "user_approved";
pub(crate) const APPROVAL_SOURCE_STATIC_ALLOWED: &str = "static_allowed";
const APPROVED_GRANT_MAC_DOMAIN_V2: &[u8] = b"sparkflow:approved-grant-token:v2\0";
const CANONICAL_PARAMS_DIGEST_DOMAIN: &[u8] = b"sparkflow:approved-grant-params:v1\0";
pub(crate) const APPROVED_GRANT_TTL_MS: u64 = 30_000;
const HMAC_BLOCK_SIZE: usize = 64;
#[cfg(unix)]
const MAX_DIR_CREATE_ATTEMPTS: usize = 4;

pub(crate) fn random_hex_16() -> io::Result<String> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(format!("CSPRNG error: {e}")))?;
    Ok(hex::encode(b))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().try_into().unwrap_or(u64::MAX))
}

pub(crate) fn canonical_module_hash(wasm_bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(wasm_bytes)))
}

/// Derives `approval_source` strictly from `grant_id` (`P0-2`):
/// ONLY `"user_approved"` when `grant_id.starts_with("user-grant-")` (minted by
/// real `PermissionConfirm`), NEVER for `"external-static*"`.
pub(crate) fn approval_source_for_grant_id(grant_id: &str) -> &'static str {
    if grant_id.starts_with("user-grant-") {
        APPROVAL_SOURCE_USER_APPROVED
    } else {
        APPROVAL_SOURCE_STATIC_ALLOWED
    }
}

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut kb = [0_u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        kb[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let (mut ip, mut op) = ([0x36_u8; HMAC_BLOCK_SIZE], [0x5c_u8; HMAC_BLOCK_SIZE]);
    for i in 0..HMAC_BLOCK_SIZE {
        ip[i] ^= kb[i];
        op[i] ^= kb[i];
    }
    let inner = Sha256::new().chain_update(ip).chain_update(msg).finalize();
    Sha256::new()
        .chain_update(op)
        .chain_update(inner)
        .finalize()
        .into()
}

fn hash_lp(h: &mut Sha256, v: &str) {
    h.update((v.len() as u64).to_le_bytes());
    h.update(v.as_bytes());
}

fn push_lp(out: &mut Vec<u8>, v: &str) {
    out.extend_from_slice(&(v.len() as u64).to_le_bytes());
    out.extend_from_slice(v.as_bytes());
}

pub(crate) fn compute_canonical_params_digest(
    cap: &str,
    scope: &str,
    declared_params: &[(String, String)],
    invocation_params: &[(String, String)],
) -> String {
    let mut decl: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in declared_params {
        decl.insert(k, v);
    }
    let mut rt: Vec<(&str, &str)> = invocation_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    rt.sort_unstable();
    let mut h = Sha256::new().chain_update(CANONICAL_PARAMS_DIGEST_DOMAIN);
    for s in [cap, scope] {
        hash_lp(&mut h, s);
    }
    h.update((decl.len() as u64).to_le_bytes());
    decl.into_iter().for_each(|(k, v)| {
        hash_lp(&mut h, k);
        hash_lp(&mut h, v);
    });
    h.update((rt.len() as u64).to_le_bytes());
    rt.into_iter().for_each(|(k, v)| {
        hash_lp(&mut h, k);
        hash_lp(&mut h, v);
    });
    hex::encode(h.finalize())
}

/// Complete v2 trust context bound into an HMAC-SHA256 `ApprovedGrantToken`.
pub(crate) struct ApprovedGrantV2Context<'a> {
    pub(crate) grant_id: &'a str,
    pub(crate) workflow_id: &'a str,
    pub(crate) module_hash: &'a str,
    pub(crate) workflow_hash: &'a str,
    pub(crate) dependency_lock_hash: &'a str,
    pub(crate) policy_version: &'a str,
    pub(crate) signer: &'a str,
    pub(crate) capability: &'a str,
    pub(crate) resource_scope: &'a str,
    pub(crate) effect: &'a str,
    pub(crate) sensitive: bool,
    pub(crate) batch: bool,
    pub(crate) cross_boundary_write: bool,
}

pub(crate) fn mint_approved_grant_token_v2(
    session_token: &str,
    ctx: &ApprovedGrantV2Context<'_>,
    declared_params: &[(String, String)],
    invocation_params: &[(String, String)],
) -> io::Result<Value> {
    let nonce = random_hex_16()?;
    let canonical_params_digest = compute_canonical_params_digest(
        ctx.capability,
        ctx.resource_scope,
        declared_params,
        invocation_params,
    );
    let approval_source = approval_source_for_grant_id(ctx.grant_id);
    let issued_at_ms = unix_now_ms();
    let expires_at_ms = issued_at_ms.saturating_add(APPROVED_GRANT_TTL_MS);

    let mut msg = Vec::with_capacity(512);
    msg.extend_from_slice(APPROVED_GRANT_MAC_DOMAIN_V2);
    msg.extend_from_slice(&APPROVED_GRANT_TOKEN_VERSION.to_le_bytes());
    push_lp(&mut msg, ctx.grant_id);
    push_lp(&mut msg, &nonce);
    push_lp(&mut msg, ctx.workflow_id);
    push_lp(&mut msg, ctx.module_hash);
    push_lp(&mut msg, ctx.workflow_hash);
    push_lp(&mut msg, ctx.dependency_lock_hash);
    push_lp(&mut msg, ctx.policy_version);
    push_lp(&mut msg, ctx.signer);
    push_lp(&mut msg, ctx.capability);
    push_lp(&mut msg, &canonical_params_digest);
    push_lp(&mut msg, ctx.resource_scope);
    push_lp(&mut msg, ctx.effect);
    msg.push(u8::from(ctx.sensitive));
    msg.push(u8::from(ctx.batch));
    msg.push(u8::from(ctx.cross_boundary_write));
    push_lp(&mut msg, approval_source);
    msg.extend_from_slice(&issued_at_ms.to_le_bytes());
    msg.extend_from_slice(&expires_at_ms.to_le_bytes());

    let key = decode_hex_32(session_token).unwrap_or_else(|| session_token.as_bytes().to_vec());
    let mac_hex = hex::encode(hmac_sha256(&key, &msg));

    Ok(json!({
        "token_version": APPROVED_GRANT_TOKEN_VERSION,
        "grant_id": ctx.grant_id,
        "nonce": nonce,
        "workflow_id": ctx.workflow_id,
        "module_hash": ctx.module_hash,
        "workflow_hash": ctx.workflow_hash,
        "dependency_lock_hash": ctx.dependency_lock_hash,
        "policy_version": ctx.policy_version,
        "signer": ctx.signer,
        "capability": ctx.capability,
        "canonical_params_digest": canonical_params_digest,
        "resource_scope": ctx.resource_scope,
        "effect": ctx.effect,
        "sensitive": ctx.sensitive,
        "batch": ctx.batch,
        "cross_boundary_write": ctx.cross_boundary_write,
        "approval_source": approval_source,
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
        "mac_hex": mac_hex,
    }))
}

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnedSocketDir {
    pub(crate) path: PathBuf,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) uid: u32,
}

#[cfg(unix)]
pub(crate) fn create_atomic_private_wasm_dir_at(dir: PathBuf) -> io::Result<OwnedSocketDir> {
    use rustix::fs::{CWD, Mode, OFlags, fchmod, fstat, openat};
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(CWD, &dir, flags, Mode::empty()).map_err(io::Error::from)?;
    let mut st = fstat(&fd).map_err(io::Error::from)?;
    if (st.st_mode & 0o777) != 0o700 {
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(io::Error::from)?;
        st = fstat(&fd).map_err(io::Error::from)?;
        if (st.st_mode & 0o777) != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dir mode changed",
            ));
        }
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(OwnedSocketDir {
        path: dir,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        uid: st.st_uid as u32,
    })
}

#[cfg(unix)]
pub(crate) fn create_atomic_private_wasm_socket_in(
    base: &Path,
) -> io::Result<(OwnedSocketDir, PathBuf)> {
    let mut last_err = None;
    for _ in 0..MAX_DIR_CREATE_ATTEMPTS {
        let tag = format!("sfwh-{}", random_hex_16()?);
        let cand = base.join(&tag);
        let dir = if cand.join("h.sock").as_os_str().len() < 96 {
            cand
        } else {
            PathBuf::from("/tmp").join(&tag)
        };
        match create_atomic_private_wasm_dir_at(dir) {
            Ok(owned) => {
                let sock = owned.path.join("h.sock");
                return Ok((owned, sock));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "socket dir collision")))
}

#[cfg(unix)]
pub(crate) fn remove_owned_socket_dir(owned: &OwnedSocketDir) {
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, openat, unlinkat};
    use std::os::unix::fs::MetadataExt;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(dirfd) = openat(CWD, &owned.path, flags, Mode::empty()) else {
        return;
    };
    let Ok(st) = fstat(&dirfd) else { return };
    #[allow(clippy::unnecessary_cast)]
    if (st.st_dev as u64, st.st_ino as u64) != (owned.dev, owned.ino) {
        return;
    }
    let _ = unlinkat(&dirfd, "h.sock", AtFlags::empty());
    drop(dirfd);
    if fs::symlink_metadata(&owned.path).is_ok_and(|m| {
        !m.file_type().is_symlink() && m.is_dir() && (m.dev(), m.ino()) == (owned.dev, owned.ino)
    }) {
        let _ = fs::remove_dir(&owned.path);
    }
}

/// Pure peer credential verifier (`P1-9`). Rejects any peer whose UID does not
/// match `expected_uid` or whose PID does not match `expected_pid`.
#[cfg(all(unix, any(target_os = "linux", test)))]
pub(crate) fn check_unix_peer_cred(
    expected_pid: u32,
    expected_uid: u32,
    actual_pid: u32,
    actual_uid: u32,
) -> Result<(), String> {
    if actual_uid != expected_uid {
        return Err(format!(
            "wasm-host peer UID mismatch: expected {expected_uid}, got {actual_uid}"
        ));
    }
    if actual_pid != expected_pid {
        return Err(format!(
            "wasm-host peer PID mismatch: expected {expected_pid}, got {actual_pid}"
        ));
    }
    Ok(())
}

/// Verifies the Unix domain socket directory, socket inode ownership/mode,
/// child liveness, and kernel peer credentials (`SO_PEERCRED` on Linux) BEFORE
/// writing the one-time `Hello { token }` frame (`P1-9`).
#[cfg(unix)]
pub(crate) fn verify_unix_wasm_peer(
    stream: &std::os::unix::net::UnixStream,
    owned: &OwnedSocketDir,
    child: &mut std::process::Child,
) -> Result<(), String> {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, openat, statat};

    let expected_pid = child.id();
    if let Ok(Some(status)) = child.try_wait() {
        return Err(format!(
            "wasm-host child {expected_pid} exited ({status}) before peer verification"
        ));
    }

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dirfd = openat(CWD, &owned.path, flags, Mode::empty())
        .map_err(|e| format!("wasm-host socket dir vanished: {e}"))?;
    let dir_st = fstat(&dirfd).map_err(|e| format!("fstat wasm-host socket dir: {e}"))?;
    #[allow(clippy::unnecessary_cast)]
    if (dir_st.st_dev as u64, dir_st.st_ino as u64) != (owned.dev, owned.ino)
        || (dir_st.st_uid as u32) != owned.uid
        || (dir_st.st_mode & 0o777) != 0o700
    {
        return Err("wasm-host socket dir ownership or mode tampered".into());
    }

    let sock_st = statat(&dirfd, "h.sock", AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| format!("stat wasm-host socket: {e}"))?;
    let ftype = FileType::from_raw_mode(sock_st.st_mode);
    if ftype != FileType::Socket {
        return Err("wasm-host endpoint is not a regular Unix socket".into());
    }
    #[allow(clippy::unnecessary_cast)]
    if (sock_st.st_uid as u32) != owned.uid {
        return Err(format!(
            "wasm-host socket owner UID mismatch: expected {}, got {}",
            owned.uid, sock_st.st_uid
        ));
    }
    if (sock_st.st_mode & 0o077) != 0 {
        return Err(format!(
            "wasm-host socket permissions too permissive: {:o}",
            sock_st.st_mode & 0o777
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let cred = rustix::net::sockopt::socket_peercred(stream)
            .map_err(|e| format!("SO_PEERCRED verification failed: {e}"))?;
        let actual_pid = cred.pid.as_raw_nonzero().get() as u32;
        let actual_uid = cred.uid.as_raw();
        check_unix_peer_cred(expected_pid, owned.uid, actual_pid, actual_uid)?;
    }

    #[cfg(not(target_os = "linux"))]
    let _ = stream;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_source_derivation_forbids_external_static_as_user_approved() {
        assert_eq!(
            approval_source_for_grant_id("user-grant-1-plugin://x/fs.delete"),
            APPROVAL_SOURCE_USER_APPROVED
        );
        assert_eq!(
            approval_source_for_grant_id("user-grant-42"),
            APPROVAL_SOURCE_USER_APPROVED
        );
        for non_user in [
            "external-static:1:plugin://x/fs.delete",
            "external-static",
            "grant-1",
            "user-grant",
            "",
        ] {
            assert_eq!(
                approval_source_for_grant_id(non_user),
                APPROVAL_SOURCE_STATIC_ALLOWED,
                "grant_id `{non_user}` must NEVER map to user_approved"
            );
        }
    }

    #[test]
    fn v2_grant_token_binds_all_fields_and_matches_rfc4231() {
        let m1 = hex::encode(hmac_sha256(&[0x0b_u8; 20], b"Hi There"));
        let msg6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let m6 = hex::encode(hmac_sha256(&[0xaa_u8; 131], msg6));
        assert_eq!(
            m1,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            m6,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        let decl = [("a".into(), "path".into()), ("z".into(), "str".into())];
        let run = [("a".into(), "/tmp/a.txt".into()), ("z".into(), "hi".into())];
        let d1 = compute_canonical_params_digest("fs.write", "/tmp/a.txt", &decl, &run);
        let d2 = compute_canonical_params_digest(
            "fs.write",
            "/tmp/a.txt",
            &[decl[1].clone(), decl[0].clone()],
            &[run[1].clone(), run[0].clone()],
        );
        assert_eq!(d1, d2);

        let wf = format!("sha256:{}", "11".repeat(32));
        let mod_h = canonical_module_hash(b"\0asm\x01\0\0\0");
        let lock_h = format!("sha256:{}", "22".repeat(32));
        let ctx = ApprovedGrantV2Context {
            grant_id: "user-grant-1-fs.delete",
            workflow_id: "wf.del",
            module_hash: &mod_h,
            workflow_hash: &wf,
            dependency_lock_hash: &lock_h,
            policy_version: "sparkflow.wasm-host.policy.v1",
            signer: "unverified-local:wf.del",
            capability: "fs.write",
            resource_scope: "/tmp/a.txt",
            effect: "reversible",
            sensitive: true,
            batch: false,
            cross_boundary_write: true,
        };
        let t = mint_approved_grant_token_v2(&"ab".repeat(32), &ctx, &decl, &run).unwrap();
        assert_eq!(t["token_version"].as_u64(), Some(2));
        assert_eq!(t["grant_id"].as_str(), Some("user-grant-1-fs.delete"));
        assert_eq!(t["module_hash"].as_str(), Some(mod_h.as_str()));
        assert_eq!(t["workflow_hash"].as_str(), Some(wf.as_str()));
        assert_eq!(t["dependency_lock_hash"].as_str(), Some(lock_h.as_str()));
        assert_eq!(t["signer"].as_str(), Some("unverified-local:wf.del"));
        assert_eq!(t["approval_source"].as_str(), Some("user_approved"));
        assert_eq!(t["canonical_params_digest"].as_str(), Some(d1.as_str()));
        assert_eq!(t["nonce"].as_str().unwrap().len(), 32);
        assert_eq!(t["mac_hex"].as_str().unwrap().len(), 64);
        assert_eq!(
            t["expires_at_ms"].as_u64().unwrap() - t["issued_at_ms"].as_u64().unwrap(),
            APPROVED_GRANT_TTL_MS
        );
    }

    #[cfg(unix)]
    #[test]
    fn peer_cred_check_rejects_wrong_pid_and_wrong_uid() {
        assert!(check_unix_peer_cred(1234, 501, 1234, 501).is_ok());
        let bad_pid = check_unix_peer_cred(1234, 501, 9999, 501).unwrap_err();
        assert!(bad_pid.contains("PID mismatch"));
        let bad_uid = check_unix_peer_cred(1234, 501, 1234, 0).unwrap_err();
        assert!(bad_uid.contains("UID mismatch"));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_private_wasm_dir_rejects_existing_and_verifies_dev_ino_before_cleanup() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let (pre, sym) = (tmp.path().join("pre"), tmp.path().join("sym"));
        fs::create_dir(&pre).unwrap();
        symlink(tmp.path(), &sym).unwrap();
        for p in [pre, sym] {
            assert_eq!(
                create_atomic_private_wasm_dir_at(p).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        let (owned, sock) = create_atomic_private_wasm_socket_in(tmp.path()).unwrap();
        let mode = fs::symlink_metadata(&owned.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let suf = owned
            .path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("sfwh-")
            .unwrap();
        assert!(mode == 0o700 && suf.len() == 32 && suf.bytes().all(|b| b.is_ascii_hexdigit()));
        fs::write(&sock, b"x").unwrap();
        remove_owned_socket_dir(&owned);
        assert!(!owned.path.exists());
        let (owned2, sock2) = create_atomic_private_wasm_socket_in(tmp.path()).unwrap();
        let parked2 = tmp.path().join("parked-owned2");
        fs::rename(&owned2.path, &parked2).unwrap();
        fs::create_dir(&owned2.path).unwrap();
        let victim = owned2.path.join("keep.txt");
        fs::write(&victim, b"precious").unwrap();
        fs::write(&sock2, b"decoy").unwrap();
        remove_owned_socket_dir(&owned2);
        assert!(victim.exists() && sock2.exists());
        let _ = fs::remove_dir(&parked2);
    }
}
