//! Length-bounded JSON-RPC framing and reusable script workers.
#[cfg(not(unix))]
use crate::process::configure_process_group;
use crate::{
    env::{
        ScriptRuntimeError, default_controlled_path, sanitized_environment_with_sandbox,
        try_default_controlled_path,
    },
    file_identity::{FileIdentity, verify_path_matches_identity},
    process::{CancellationToken, validate_absolute_program},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};
use thiserror::Error;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 4 * 1024;
const MAX_HEADER_LINES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameMode {
    Ndjson,
    ContentLength,
}

#[derive(Debug, Error)]
pub enum JsonRpcError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("frame exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("invalid frame header")]
    InvalidHeader,
    #[error("JSON decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("worker lock poisoned")]
    LockPoisoned,
    #[error("worker timed out")]
    TimedOut,
    #[error("worker cancelled")]
    Cancelled,
    #[error("worker exited")]
    WorkerExited,
    #[error("response id did not match request")]
    MismatchedId,
    #[error("worker returned JSON-RPC error: {0}")]
    RemoteError(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonRpcRequest<T> {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    pub params: T,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonRpcResponse<T> {
    pub jsonrpc: String,
    pub id: u64,
    pub result: Option<T>,
    pub error: Option<serde_json::Value>,
}

pub fn encode_frame<T: Serialize>(
    value: &T,
    mode: FrameMode,
    max: usize,
) -> Result<Vec<u8>, JsonRpcError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > max {
        return Err(JsonRpcError::FrameTooLarge { limit: max });
    }
    let mut output = Vec::with_capacity(bytes.len() + 32);
    match mode {
        FrameMode::Ndjson => {
            output.extend_from_slice(&bytes);
            output.push(b'\n');
        }
        FrameMode::ContentLength => {
            output.extend_from_slice(format!("Content-Length: {}\r\n\r\n", bytes.len()).as_bytes());
            output.extend_from_slice(&bytes);
        }
    }
    Ok(output)
}

pub fn encode_jsonrpc_frame<T: Serialize>(
    value: &T,
    mode: FrameMode,
    max: usize,
) -> Result<Vec<u8>, JsonRpcError> {
    encode_frame(value, mode, max)
}

pub fn decode_frame<R: BufRead>(
    reader: &mut R,
    mode: FrameMode,
    max: usize,
) -> Result<Vec<u8>, JsonRpcError> {
    match mode {
        FrameMode::Ndjson => decode_ndjson_bounded(reader, max),
        FrameMode::ContentLength => decode_content_length_bounded(reader, max),
    }
}

fn decode_ndjson_bounded<R: BufRead>(reader: &mut R, max: usize) -> Result<Vec<u8>, JsonRpcError> {
    let mut line = Vec::with_capacity(max.min(8192));
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            if line.is_empty() {
                return Err(JsonRpcError::WorkerExited);
            }
            break;
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buffer.len(), |index| index + 1);
        if line.len().saturating_add(take) > max.saturating_add(1) {
            return Err(JsonRpcError::FrameTooLarge { limit: max });
        }
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    while line
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        line.pop();
    }
    if line.len() > max {
        return Err(JsonRpcError::FrameTooLarge { limit: max });
    }
    Ok(line)
}

fn decode_content_length_bounded<R: BufRead>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>, JsonRpcError> {
    let mut header_line = Vec::new();
    let mut header_bytes = 0_usize;
    let mut header_lines = 0_usize;
    let mut length = None;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Err(JsonRpcError::WorkerExited);
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buffer.len(), |index| index + 1);
        if header_bytes.saturating_add(take) > MAX_HEADER_BYTES {
            return Err(JsonRpcError::FrameTooLarge {
                limit: MAX_HEADER_BYTES,
            });
        }
        header_line.extend_from_slice(&buffer[..take]);
        header_bytes += take;
        reader.consume(take);
        if newline.is_none() {
            continue;
        }
        header_lines += 1;
        if header_lines > MAX_HEADER_LINES {
            return Err(JsonRpcError::FrameTooLarge {
                limit: MAX_HEADER_LINES,
            });
        }
        while header_line
            .last()
            .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
        {
            header_line.pop();
        }
        if header_line.is_empty() {
            break;
        }
        let line = std::str::from_utf8(&header_line).map_err(|_| JsonRpcError::InvalidHeader)?;
        if let Some(value) = line.strip_prefix("Content-Length:") {
            length = value.trim().parse::<usize>().ok();
        }
        header_line.clear();
    }
    let length = length.ok_or(JsonRpcError::InvalidHeader)?;
    if length > max {
        return Err(JsonRpcError::FrameTooLarge { limit: max });
    }
    let mut bytes = vec![0_u8; length];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub struct PersistentWorkerConfig {
    pub program: String,
    pub args: Vec<String>,
    pub mode: FrameMode,
    pub max_frame_bytes: usize,
    pub controlled_path: String,
    pub allowed_sensitive_env: BTreeSet<String>,
    pub require_absolute_program: bool,
    pub read_only_sandbox: bool,
    pub expected_program_identity: Option<FileIdentity>,
    pub expected_program_sha256: Option<String>,
    pub verified_program_file: Option<Arc<fs::File>>,
}

impl PersistentWorkerConfig {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            mode: FrameMode::Ndjson,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            controlled_path: default_controlled_path(),
            allowed_sensitive_env: BTreeSet::new(),
            require_absolute_program: false,
            read_only_sandbox: false,
            expected_program_identity: None,
            expected_program_sha256: None,
            verified_program_file: None,
        }
    }

    pub fn try_new(program: impl Into<String>) -> Result<Self, ScriptRuntimeError> {
        Ok(Self {
            program: program.into(),
            args: Vec::new(),
            mode: FrameMode::Ndjson,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            controlled_path: try_default_controlled_path()?,
            allowed_sensitive_env: BTreeSet::new(),
            require_absolute_program: false,
            read_only_sandbox: false,
            expected_program_identity: None,
            expected_program_sha256: None,
            verified_program_file: None,
        })
    }
}

struct WorkerResponse {
    id: u64,
    bytes: Vec<u8>,
}

#[cfg(windows)]
enum WorkerChild {
    Std(Child),
    Restricted(crate::windows_sandbox::RestrictedWindowsChild),
}

#[cfg(windows)]
impl WorkerChild {
    fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Std(c) => c.kill(),
            Self::Restricted(c) => c.kill(),
        }
    }

    fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        match self {
            Self::Std(c) => c.wait(),
            Self::Restricted(c) => c.wait(),
        }
    }
}

#[cfg(windows)]
enum WorkerStdin {
    Std(std::process::ChildStdin),
    Pipe(fs::File),
}

#[cfg(windows)]
impl Write for WorkerStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Std(s) => s.write(buf),
            Self::Pipe(f) => f.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Std(s) => s.flush(),
            Self::Pipe(f) => f.flush(),
        }
    }
}

pub struct PersistentJsonRpcWorker {
    #[cfg(unix)]
    child: Mutex<Child>,
    #[cfg(windows)]
    child: Mutex<WorkerChild>,
    #[cfg(windows)]
    job: Mutex<crate::windows_job::WindowsJobObject>,
    _held_program_file: Option<fs::File>,
    #[cfg(unix)]
    stdin: Mutex<std::process::ChildStdin>,
    #[cfg(windows)]
    stdin: Mutex<WorkerStdin>,
    responses: Mutex<Receiver<Result<WorkerResponse, JsonRpcError>>>,
    query_lock: Mutex<()>,
    next_id: AtomicU64,
    terminated: AtomicBool,
    #[cfg(all(test, unix))]
    terminate_executions: std::sync::atomic::AtomicUsize,
    mode: FrameMode,
    max_frame_bytes: usize,
}

pub type PersistentWorker = PersistentJsonRpcWorker;

impl PersistentJsonRpcWorker {
    pub fn spawn(
        program: &str,
        args: &[String],
        mode: FrameMode,
        max_frame_bytes: usize,
    ) -> Result<Self, JsonRpcError> {
        Self::spawn_config(PersistentWorkerConfig {
            args: args.to_vec(),
            mode,
            max_frame_bytes,
            ..PersistentWorkerConfig::new(program)
        })
    }

    pub fn spawn_config(config: PersistentWorkerConfig) -> Result<Self, JsonRpcError> {
        Self::spawn_config_with_env(config, &BTreeMap::new())
    }

    pub fn spawn_with_env(
        program: &str,
        args: &[String],
        mode: FrameMode,
        max_frame_bytes: usize,
        env: &BTreeMap<String, String>,
    ) -> Result<Self, JsonRpcError> {
        Self::spawn_config_with_env(
            PersistentWorkerConfig {
                args: args.to_vec(),
                mode,
                max_frame_bytes,
                ..PersistentWorkerConfig::new(program)
            },
            env,
        )
    }

    pub fn spawn_config_with_env(
        config: PersistentWorkerConfig,
        env: &BTreeMap<String, String>,
    ) -> Result<Self, JsonRpcError> {
        if config.program.trim().is_empty() {
            return Err(JsonRpcError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty worker",
            )));
        }
        let controlled_path = if config.controlled_path.trim().is_empty() {
            try_default_controlled_path()
                .map_err(|error| JsonRpcError::Io(io::Error::other(error.to_string())))?
        } else {
            config.controlled_path.clone()
        };
        if config.require_absolute_program {
            validate_absolute_program(Path::new(&config.program)).map_err(|error| {
                JsonRpcError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    error.to_string(),
                ))
            })?;
        }
        let mut held_program_file = None;
        if let Some(expected_id) = config.expected_program_identity {
            let fresh = verify_path_matches_identity(
                Path::new(&config.program),
                expected_id,
                config.expected_program_sha256.as_deref(),
                true,
                128 * 1024 * 1024,
                config.verified_program_file.as_deref(),
            )?;
            held_program_file = Some(fresh);
        }
        let sanitized_env = sanitized_environment_with_sandbox(
            &controlled_path,
            env,
            &config.allowed_sensitive_env,
            config.read_only_sandbox,
        );

        #[cfg(windows)]
        let (worker_child, job, stdin, receiver) = if config.read_only_sandbox {
            // Fail closed: Low-IL restricted token is mandatory for read-only workers
            // on Windows — never fall back to Medium/High IL.
            let (mut restricted, job) = crate::windows_sandbox::spawn_low_integrity_child(
                Path::new(&config.program),
                &config.args,
                &sanitized_env,
                None,
                true,
                false,
            )?;
            let stdin = restricted
                .take_stdin()
                .map(WorkerStdin::Pipe)
                .ok_or_else(|| io::Error::other("worker stdin unavailable"))?;
            let stdout = restricted
                .take_stdout()
                .ok_or_else(|| io::Error::other("worker stdout unavailable"))?;
            let (sender, receiver) = mpsc::channel();
            spawn_response_reader(stdout, config.mode, config.max_frame_bytes, sender);
            (WorkerChild::Restricted(restricted), job, stdin, receiver)
        } else {
            let mut command = Command::new(&config.program);
            command
                .args(&config.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            command.env_clear();
            for (key, value) in &sanitized_env {
                command.env(key, value);
            }
            configure_process_group(&mut command);
            let mut child = command.spawn()?;
            let job =
                match crate::windows_job::WindowsJobObject::attach_suspended_child(&child, false) {
                    Ok(job) => job,
                    Err(error) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(error.into());
                    }
                };
            let stdin = child
                .stdin
                .take()
                .map(WorkerStdin::Std)
                .ok_or_else(|| io::Error::other("worker stdin unavailable"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("worker stdout unavailable"))?;
            let (sender, receiver) = mpsc::channel();
            spawn_response_reader(stdout, config.mode, config.max_frame_bytes, sender);
            (WorkerChild::Std(child), job, stdin, receiver)
        };

        #[cfg(unix)]
        let (worker_child, stdin, receiver) = {
            #[cfg(target_os = "macos")]
            let mut command = if config.read_only_sandbox {
                let mut cmd = Command::new("/usr/bin/sandbox-exec");
                cmd.arg("-p")
                    .arg(crate::process::MACOS_READ_ONLY_SEATBELT_PROFILE)
                    .arg("--")
                    .arg(&config.program)
                    .args(&config.args);
                cmd
            } else {
                let mut cmd = Command::new(&config.program);
                cmd.args(&config.args);
                cmd
            };
            #[cfg(not(target_os = "macos"))]
            let mut command = {
                let mut cmd = Command::new(&config.program);
                cmd.args(&config.args);
                cmd
            };
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            command.env_clear();
            for (key, value) in &sanitized_env {
                command.env(key, value);
            }
            crate::process::configure_process_group_sandboxed(
                &mut command,
                config.read_only_sandbox,
            );
            let mut child = command.spawn()?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("worker stdin unavailable"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("worker stdout unavailable"))?;
            let (sender, receiver) = mpsc::channel();
            spawn_response_reader(stdout, config.mode, config.max_frame_bytes, sender);
            (child, stdin, receiver)
        };

        Ok(Self {
            child: Mutex::new(worker_child),
            #[cfg(windows)]
            job: Mutex::new(job),
            _held_program_file: held_program_file,
            stdin: Mutex::new(stdin),
            responses: Mutex::new(receiver),
            query_lock: Mutex::new(()),
            next_id: AtomicU64::new(1),
            terminated: AtomicBool::new(false),
            #[cfg(all(test, unix))]
            terminate_executions: std::sync::atomic::AtomicUsize::new(0),
            mode: config.mode,
            max_frame_bytes: config.max_frame_bytes,
        })
    }

    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::Acquire)
    }

    pub fn query<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
        timeout: Duration,
    ) -> Result<R, JsonRpcError> {
        self.query_with_cancellation(method, params, timeout, None)
    }

    pub fn query_with_cancellation<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
        timeout: Duration,
        cancellation: Option<&CancellationToken>,
    ) -> Result<R, JsonRpcError> {
        let _query_guard = self
            .query_lock
            .lock()
            .map_err(|_| JsonRpcError::LockPoisoned)?;
        if self.terminated.load(Ordering::Acquire) {
            return Err(JsonRpcError::WorkerExited);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id,
            method: method.to_owned(),
            params,
        };
        let frame = encode_frame(&request, self.mode, self.max_frame_bytes)?;
        {
            let mut input = self.stdin.lock().map_err(|_| JsonRpcError::LockPoisoned)?;
            input.write_all(&frame)?;
            input.flush()?;
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                self.terminate();
                return Err(JsonRpcError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                self.terminate();
                return Err(JsonRpcError::TimedOut);
            }
            let wait_for = remaining.min(Duration::from_millis(5));
            let response = self
                .responses
                .lock()
                .map_err(|_| JsonRpcError::LockPoisoned)?
                .recv_timeout(wait_for);
            let response = match response {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => return Err(error),
                Err(RecvTimeoutError::Timeout) if remaining > wait_for => continue,
                Err(RecvTimeoutError::Timeout) => {
                    self.terminate();
                    return Err(JsonRpcError::TimedOut);
                }
                Err(RecvTimeoutError::Disconnected) => return Err(JsonRpcError::WorkerExited),
            };
            if response.id != id {
                return Err(JsonRpcError::MismatchedId);
            }
            let response: JsonRpcResponse<R> = serde_json::from_slice(&response.bytes)?;
            if let Some(error) = response.error {
                return Err(JsonRpcError::RemoteError(error.to_string()));
            }
            return response.result.ok_or(JsonRpcError::InvalidHeader);
        }
    }

    pub fn terminate(&self) {
        if self.terminated.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(all(test, unix))]
        self.terminate_executions.fetch_add(1, Ordering::AcqRel);
        #[cfg(windows)]
        if let Ok(mut job) = self.job.lock() {
            job.terminate_and_close(1);
        }
        if let Ok(mut child) = self.child.lock() {
            #[cfg(unix)]
            let pid = child.id() as i32;
            #[cfg(unix)]
            if pid > 0 {
                // SAFETY: pid is the process-group leader created above.
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGTERM);
                }
                thread::sleep(Duration::from_millis(20));
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            #[cfg(unix)]
            crate::process::kill_group_and_wait_gone(pid);
        }
    }
}

impl Drop for PersistentJsonRpcWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn spawn_response_reader<R: Read + Send + 'static>(
    reader: R,
    mode: FrameMode,
    max: usize,
    sender: Sender<Result<WorkerResponse, JsonRpcError>>,
) {
    thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let frame = decode_frame(&mut reader, mode, max);
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    let _ = sender.send(Err(error));
                    return;
                }
            };
            let value: Result<serde_json::Value, _> = serde_json::from_slice(&frame);
            let value = match value {
                Ok(value) => value,
                Err(error) => {
                    let _ = sender.send(Err(JsonRpcError::Json(error)));
                    return;
                }
            };
            let id = value.get("id").and_then(ValueId::as_u64).unwrap_or(0);
            if sender
                .send(Ok(WorkerResponse { id, bytes: frame }))
                .is_err()
            {
                return;
            }
        }
    });
}

struct ValueId;
impl ValueId {
    fn as_u64(value: &serde_json::Value) -> Option<u64> {
        value.as_u64()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn supports_ndjson_worker_reuse_and_returns_result_payload() {
        let worker_args = vec![
            "-c".to_owned(),
            r#"while IFS= read -r line; do id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p'); printf '{"jsonrpc":"2.0","id":%s,"result":{"ok":true}}\n' "$id"; done"#.to_owned(),
        ];
        let worker = PersistentJsonRpcWorker::spawn(
            "/bin/sh",
            &worker_args,
            FrameMode::Ndjson,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .expect("worker");
        let first: serde_json::Value = worker
            .query(
                "query",
                serde_json::json!({"q":"one"}),
                Duration::from_millis(120),
            )
            .expect("first response");
        let second: serde_json::Value = worker
            .query(
                "query",
                serde_json::json!({"q":"two"}),
                Duration::from_millis(120),
            )
            .expect("second response");
        assert_eq!(first["ok"], true);
        assert_eq!(second["ok"], true);
    }

    #[test]
    fn content_length_frames_are_bounded() {
        let value = serde_json::json!({"jsonrpc":"2.0","id":1});
        let frame = encode_frame(&value, FrameMode::ContentLength, 128).expect("frame");
        let mut reader = std::io::BufReader::new(frame.as_slice());
        let decoded = decode_frame(&mut reader, FrameMode::ContentLength, 128).expect("decode");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&decoded).expect("json"),
            value
        );
    }

    #[test]
    fn oversized_unterminated_ndjson_is_rejected_before_buffering() {
        let bytes = vec![b'x'; DEFAULT_MAX_FRAME_BYTES * 4];
        let mut reader = std::io::BufReader::new(bytes.as_slice());
        assert!(matches!(
            decode_frame(&mut reader, FrameMode::Ndjson, DEFAULT_MAX_FRAME_BYTES),
            Err(JsonRpcError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn excessive_content_length_headers_are_bounded() {
        let mut bytes = Vec::new();
        for _ in 0..32 {
            bytes.extend_from_slice(b"X-Noise: value\r\n");
        }
        bytes.extend_from_slice(b"\r\n{}");
        let mut reader = std::io::BufReader::new(bytes.as_slice());
        assert!(matches!(
            decode_frame(
                &mut reader,
                FrameMode::ContentLength,
                DEFAULT_MAX_FRAME_BYTES
            ),
            Err(JsonRpcError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn terminate_is_strictly_idempotent_across_repeated_calls_and_drop() {
        let worker_args = vec!["-c".to_owned(), "sleep 30".to_owned()];
        let worker = PersistentJsonRpcWorker::spawn(
            "/bin/sh",
            &worker_args,
            FrameMode::Ndjson,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .expect("spawn worker");
        assert!(!worker.is_terminated());

        worker.terminate();
        assert!(worker.is_terminated());
        assert_eq!(worker.terminate_executions.load(Ordering::Acquire), 1);

        let repeat_started = std::time::Instant::now();
        for _ in 0..8 {
            worker.terminate();
        }
        assert_eq!(worker.terminate_executions.load(Ordering::Acquire), 1);
        drop(worker);
        assert!(
            repeat_started.elapsed() < Duration::from_millis(50),
            "repeated terminate + drop must be an instant no-op, took {:?}",
            repeat_started.elapsed()
        );
    }

    #[test]
    fn timeout_then_terminate_and_drop_executes_termination_once() {
        let worker_args = vec!["-c".to_owned(), "sleep 30".to_owned()];
        let worker = PersistentJsonRpcWorker::spawn(
            "/bin/sh",
            &worker_args,
            FrameMode::Ndjson,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .expect("spawn worker");

        let err = worker
            .query::<serde_json::Value, serde_json::Value>(
                "query",
                serde_json::json!({}),
                Duration::from_millis(30),
            )
            .expect_err("slow worker must time out");
        assert!(matches!(err, JsonRpcError::TimedOut));
        assert!(worker.is_terminated());
        assert_eq!(worker.terminate_executions.load(Ordering::Acquire), 1);

        let follow_up_started = std::time::Instant::now();
        worker.terminate();
        worker.terminate();
        assert_eq!(worker.terminate_executions.load(Ordering::Acquire), 1);
        assert!(matches!(
            worker.query::<serde_json::Value, serde_json::Value>(
                "query",
                serde_json::json!({}),
                Duration::from_millis(30),
            ),
            Err(JsonRpcError::WorkerExited)
        ));
        drop(worker);
        assert!(
            follow_up_started.elapsed() < Duration::from_millis(50),
            "post-timeout terminate + drop must not sleep or re-signal, took {:?}",
            follow_up_started.elapsed()
        );
    }

    #[test]
    fn worker_config_respects_allowed_sensitive_env() {
        let worker_args = vec![
            "-c".to_owned(),
            r#"while IFS= read -r line; do id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p'); printf '{"jsonrpc":"2.0","id":%s,"result":{"pid":"%s","tok":"%s","host":"%s"}}\n' "$id" "${SPARKFLOW_PLUGIN_ID:-UNSET}" "${SPARKFLOW_VAR_API_TOKEN:-UNSET}" "${SPARKFLOW_SCRIPT_HOST_TOKEN:-UNSET}"; done"#.to_owned(),
        ];
        let mut env = BTreeMap::new();
        env.insert("SPARKFLOW_PLUGIN_ID".into(), "demo".into());
        env.insert("SPARKFLOW_VAR_API_TOKEN".into(), "var-secret".into());
        env.insert("SPARKFLOW_SCRIPT_HOST_TOKEN".into(), "host-secret".into());

        let mut config = PersistentWorkerConfig::new("/bin/sh");
        config.args = worker_args;
        config.allowed_sensitive_env = crate::env::allowed_plugin_runtime_env_keys(&env);
        let worker =
            PersistentJsonRpcWorker::spawn_config_with_env(config, &env).expect("spawn worker");
        let response: serde_json::Value = worker
            .query("query", serde_json::json!({}), Duration::from_millis(200))
            .expect("worker response");
        assert_eq!(response["pid"], "demo");
        assert_eq!(response["tok"], "var-secret");
        assert_eq!(response["host"], "UNSET");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[test]
    fn windows_read_only_persistent_worker_blocks_disk_writes_and_deletes_while_serving_rpc() {
        let where_out = std::process::Command::new("where.exe")
            .arg("python.exe")
            .output();
        let Some(py_path) = where_out
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.to_ascii_lowercase().contains("windowsapps"))
                    .map(PathBuf::from)
            })
            .and_then(|p| fs::canonicalize(p).ok())
        else {
            return;
        };

        let dir = tempdir().expect("tempdir");
        let existing = dir.path().join("protected.txt");
        let created = dir.path().join("forbidden.txt");
        fs::write(&existing, b"original-data").expect("seed protected file");

        let script = r#"
import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    rid = req["id"]
    method = req["method"]
    params = req.get("params") or {}
    if method == "echo":
        res = {"echo": params.get("msg")}
    elif method == "write":
        try:
            with open(params["path"], "w", encoding="utf-8") as fh:
                fh.write("CORRUPTED")
            res = {"denied": False}
        except OSError as exc:
            res = {"denied": True, "errno": exc.errno}
    elif method == "delete":
        try:
            os.unlink(params["path"])
            res = {"denied": False}
        except OSError as exc:
            res = {"denied": True, "errno": exc.errno}
    else:
        res = {"unknown": method}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
    sys.stdout.flush()
"#;

        let mut config = PersistentWorkerConfig::try_new(py_path.to_string_lossy().into_owned())
            .expect("config");
        config.args = vec![
            "-I".into(),
            "-B".into(),
            "-S".into(),
            "-u".into(),
            "-c".into(),
            script.into(),
        ];
        config.read_only_sandbox = true;

        let worker = PersistentJsonRpcWorker::spawn_config(config).expect("spawn Low-IL worker");
        let echo1: serde_json::Value = worker
            .query(
                "echo",
                serde_json::json!({"msg": "hello"}),
                Duration::from_secs(3),
            )
            .expect("echo1");
        assert_eq!(echo1["echo"], "hello");

        let write_res: serde_json::Value = worker
            .query(
                "write",
                serde_json::json!({"path": created.to_string_lossy()}),
                Duration::from_secs(3),
            )
            .expect("write probe");
        assert_eq!(
            write_res["denied"], true,
            "Low-IL worker must not create/write Medium-IL file"
        );
        assert!(
            !created.exists() || fs::read(&created).unwrap_or_default().is_empty(),
            "Low-IL worker must not write bytes to disk"
        );

        let delete_res: serde_json::Value = worker
            .query(
                "delete",
                serde_json::json!({"path": existing.to_string_lossy()}),
                Duration::from_secs(3),
            )
            .expect("delete probe");
        assert_eq!(
            delete_res["denied"], true,
            "Low-IL worker must not delete Medium-IL file"
        );
        assert_eq!(
            fs::read(&existing).expect("protected file must survive"),
            b"original-data"
        );

        let echo2: serde_json::Value = worker
            .query(
                "echo",
                serde_json::json!({"msg": "still-alive"}),
                Duration::from_secs(3),
            )
            .expect("echo2");
        assert_eq!(echo2["echo"], "still-alive");
    }
}
