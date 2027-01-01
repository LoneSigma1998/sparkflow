//! Length-bounded JSON-RPC framing and reusable script workers.
use crate::process::CancellationToken;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};
use thiserror::Error;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;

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
        FrameMode::Ndjson => {
            let mut line = Vec::new();
            let read = reader.read_until(b'\n', &mut line)?;
            if read == 0 {
                return Err(JsonRpcError::WorkerExited);
            }
            if line.len() > max.saturating_add(1) {
                return Err(JsonRpcError::FrameTooLarge { limit: max });
            }
            while line
                .last()
                .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
            {
                line.pop();
            }
            Ok(line)
        }
        FrameMode::ContentLength => {
            let mut length = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line)? == 0 {
                    return Err(JsonRpcError::WorkerExited);
                }
                let line = line.trim_end_matches(['\r', '\n']);
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length:") {
                    length = value.trim().parse::<usize>().ok();
                }
            }
            let length = length.ok_or(JsonRpcError::InvalidHeader)?;
            if length > max {
                return Err(JsonRpcError::FrameTooLarge { limit: max });
            }
            let mut bytes = vec![0_u8; length];
            reader.read_exact(&mut bytes)?;
            Ok(bytes)
        }
    }
}

pub struct PersistentWorkerConfig {
    pub program: String,
    pub args: Vec<String>,
    pub mode: FrameMode,
    pub max_frame_bytes: usize,
}

impl PersistentWorkerConfig {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            mode: FrameMode::Ndjson,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }
}

struct WorkerResponse {
    id: u64,
    bytes: Vec<u8>,
}

pub struct PersistentJsonRpcWorker {
    child: Mutex<Child>,
    stdin: Mutex<std::process::ChildStdin>,
    responses: Mutex<Receiver<Result<WorkerResponse, JsonRpcError>>>,
    query_lock: Mutex<()>,
    next_id: AtomicU64,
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
            program: program.to_owned(),
            args: args.to_vec(),
            mode,
            max_frame_bytes,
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
                program: program.to_owned(),
                args: args.to_vec(),
                mode,
                max_frame_bytes,
            },
            env,
        )
    }

    fn spawn_config_with_env(
        config: PersistentWorkerConfig,
        env: &BTreeMap<String, String>,
    ) -> Result<Self, JsonRpcError> {
        if config.program.trim().is_empty() {
            return Err(JsonRpcError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty worker",
            )));
        }
        let mut command = Command::new(&config.program);
        command
            .args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command.env_clear();
        command.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        for (key, value) in env {
            if key != "PATH" && !is_sensitive_env(key) {
                command.env(key, value);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: setpgid executes in the child before exec and only changes
            // that child's process-group membership.
            unsafe {
                command.pre_exec(|| {
                    if libc::setpgid(0, 0) == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::last_os_error())
                    }
                });
            }
        }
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
        Ok(Self {
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            responses: Mutex::new(receiver),
            query_lock: Mutex::new(()),
            next_id: AtomicU64::new(1),
            mode: config.mode,
            max_frame_bytes: config.max_frame_bytes,
        })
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
        if let Ok(mut child) = self.child.lock() {
            #[cfg(unix)]
            {
                let pid = child.id() as i32;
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
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for PersistentJsonRpcWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn is_sensitive_env(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
    ]
    .iter()
    .any(|item| key == *item || key.contains(item))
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
}
