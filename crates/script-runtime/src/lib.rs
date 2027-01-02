//! Sparkflow out-of-process script and Alfred Script Filter compatibility runtime.
pub mod alfred;
pub(crate) mod env;
pub mod file_identity;
pub mod jsonrpc;
pub mod process;
#[cfg(windows)]
pub(crate) mod windows_job;
pub use alfred::{
    AlfredArg, AlfredCache, AlfredError, AlfredFilterResponse, AlfredIcon, AlfredItem,
    AlfredLimits, AlfredMod, AlfredMods, AlfredResponse, AlfredText, ScriptEligibility,
    ScriptTrustState, SearchCandidate, parse_alfred_filter, parse_alfred_filter_bounded,
};
pub use env::{
    ScriptRuntimeError, allowed_plugin_runtime_env_keys, default_controlled_path,
    is_allowed_plugin_runtime_env_key, try_default_controlled_path,
};
pub use file_identity::{
    FileIdentity, VerifiedFile, file_identity_from_handle, open_nofollow_readonly,
    open_verified_file, verify_path_matches_identity,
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
