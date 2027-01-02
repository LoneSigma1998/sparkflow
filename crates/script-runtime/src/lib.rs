//! Sparkflow out-of-process script and Alfred Script Filter compatibility runtime.
pub mod alfred;
pub(crate) mod env;
pub mod file_identity;
pub mod jsonrpc;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod linux_sandbox;
pub mod process;
pub mod windows_irp;
#[cfg(windows)]
pub(crate) mod windows_job;
pub mod windows_pipe;
#[cfg(any(windows, test))]
pub(crate) mod windows_sandbox;

pub use alfred::{
    AlfredArg, AlfredCache, AlfredError, AlfredFilterResponse, AlfredIcon, AlfredItem,
    AlfredLimits, AlfredMod, AlfredMods, AlfredResponse, AlfredText, ScriptEligibility,
    ScriptTrustState, SearchCandidate, parse_alfred_filter, parse_alfred_filter_bounded,
};
pub use env::{
    ScriptRuntimeError, allowed_plugin_runtime_env_keys, default_controlled_path,
    is_allowed_plugin_runtime_env_key, try_default_controlled_path,
};
#[cfg(unix)]
pub use file_identity::SealedScriptSnapshot;
pub use file_identity::{
    FileIdentity, VerifiedFile, file_identity_from_handle, open_nofollow_readonly,
    open_verified_file, verify_path_and_read_bytes, verify_path_matches_identity,
};
pub use jsonrpc::{
    DEFAULT_MAX_FRAME_BYTES, FrameMode, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    PersistentJsonRpcWorker, PersistentWorker, PersistentWorkerConfig, decode_frame, encode_frame,
    encode_jsonrpc_frame,
};
pub use process::{
    CancellationToken, DEFAULT_GRACE_PERIOD, DEFAULT_OUTPUT_LIMIT, DEFAULT_TIMEOUT, ProcessError,
    ProcessOutput, ProcessSpec, RunnerConfig, ScriptProcessRunner,
};
#[cfg(windows)]
pub use process::{JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, WindowsJobObjectReservation};
#[cfg(windows)]
pub use windows_job::WindowsJobObject;

/// Returns `true` when this process's standard input is a pipe or socket
/// (used by isolated hosts to detect parent process exit via stdin EOF).
pub fn stdin_is_pipe_or_socket() -> bool {
    #[cfg(unix)]
    {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat on stdin fd 0 only inspects file descriptor metadata.
        if unsafe { libc::fstat(libc::STDIN_FILENO, &mut st) } != 0 {
            return false;
        }
        let kind = st.st_mode & libc::S_IFMT;
        kind == libc::S_IFIFO || kind == libc::S_IFSOCK
    }
    #[cfg(windows)]
    {
        windows_job::stdin_is_pipe_or_socket()
    }
}
