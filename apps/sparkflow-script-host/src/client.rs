use super::helpers::{read_frame, write_frame};
use super::transport::HostStream;
use super::{
    AUTHORIZATION_DENIED_CODE, AlfredResponse, HANDSHAKE_TIMEOUT, HostError, MAX_FRAME_BYTES,
    Request, Response, ScriptOutput, ScriptSpec, TIMEOUT_ERROR_CODE,
};
use sparkflow_script_runtime::{AlfredLimits, parse_alfred_filter};
use std::path::Path;

#[derive(Debug)]
pub struct ScriptHostClient {
    stream: HostStream,
    max_frame_bytes: usize,
}

impl ScriptHostClient {
    /// Connects to an in-process `ScriptHostServer` after verifying that the
    /// OS-reported server PID matches the current process before sending the
    /// handshake token (`P1-8`). For spawned child host processes, use
    /// [`Self::connect_with_expected_pid`].
    pub fn connect(path: impl AsRef<Path>, token: &str) -> Result<Self, HostError> {
        Self::connect_with_expected_pid(path, token, std::process::id())
    }

    /// Connects to a `ScriptHostServer` and verifies via OS peer-PID query
    /// (`GetNamedPipeServerProcessId` on Windows, `LOCAL_PEERPID` / `SO_PEERCRED`
    /// on Unix) that the connected endpoint is owned by `expected_pid` BEFORE
    /// transmitting `Request::Handshake { token }` (`P1-8`).
    pub fn connect_with_expected_pid(
        path: impl AsRef<Path>,
        token: &str,
        expected_pid: u32,
    ) -> Result<Self, HostError> {
        if expected_pid == 0 {
            return Err(HostError::Authentication(
                "expected script-host server PID must be non-zero".into(),
            ));
        }
        let mut stream = HostStream::connect(path.as_ref())?;
        let actual_pid = stream.server_pid().map_err(|error| {
            HostError::Authentication(format!("failed to verify script-host server PID: {error}"))
        })?;
        if actual_pid != expected_pid {
            return Err(HostError::Authentication(format!(
                "script-host server PID mismatch: expected {expected_pid}, got {actual_pid}"
            )));
        }
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        write_frame(
            &mut stream,
            MAX_FRAME_BYTES,
            &Request::Handshake {
                token: token.to_owned(),
            },
        )?;
        let response: Response = read_frame(&mut stream, MAX_FRAME_BYTES)?;
        match response {
            Response::Handshake { accepted: true, .. } => Ok(Self {
                stream,
                max_frame_bytes: MAX_FRAME_BYTES,
            }),
            Response::Handshake { error, .. } => Err(HostError::Authentication(
                error.unwrap_or_else(|| "rejected".into()),
            )),
            _ => Err(HostError::InvalidFrame),
        }
    }

    pub fn try_clone(&self) -> Result<Self, HostError> {
        Ok(Self {
            stream: self.stream.try_clone()?,
            max_frame_bytes: self.max_frame_bytes,
        })
    }

    fn request(&mut self, request: Request) -> Result<Response, HostError> {
        write_frame(&mut self.stream, self.max_frame_bytes, &request)?;
        read_frame(&mut self.stream, self.max_frame_bytes)
    }

    fn map_error_response(message: String, code: Option<String>, denied: bool) -> HostError {
        if denied || code.as_deref() == Some(AUTHORIZATION_DENIED_CODE) {
            HostError::CapabilityDenied(message)
        } else if code.as_deref() == Some(TIMEOUT_ERROR_CODE) {
            HostError::Timeout(message)
        } else {
            HostError::Execution(message)
        }
    }

    fn verify_reply_request_id(expected: &str, actual: Option<&str>) -> Result<(), HostError> {
        if actual == Some(expected) {
            Ok(())
        } else {
            Err(HostError::Protocol(format!(
                "script-host reply request_id mismatch: expected `{expected}`, got `{actual:?}`"
            )))
        }
    }

    pub fn ping(&mut self) -> Result<(), HostError> {
        match self.request(Request::Ping)? {
            Response::Pong => Ok(()),
            Response::Error {
                message,
                code,
                denied,
                ..
            } => {
                if denied || code.as_deref() == Some(AUTHORIZATION_DENIED_CODE) {
                    Err(HostError::CapabilityDenied(message))
                } else {
                    Err(HostError::Protocol(message))
                }
            }
            _ => Err(HostError::InvalidFrame),
        }
    }

    pub fn run_oneshot(
        &mut self,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<ScriptOutput, HostError> {
        let request_id = request_id.into();
        let expected_id = request_id.clone();
        self.result(&expected_id, Request::RunOneshot { request_id, spec })
    }

    pub fn query_alfred_filter(
        &mut self,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<(ScriptOutput, AlfredResponse), HostError> {
        let request_id = request_id.into();
        let expected_id = request_id.clone();
        match self.request(Request::QueryAlfredFilter { request_id, spec })? {
            Response::Result {
                request_id: echoed,
                output,
                alfred: Some(value),
            } => {
                Self::verify_reply_request_id(&expected_id, Some(&echoed))?;
                let bytes = serde_json::to_vec(&value)?;
                let response = parse_alfred_filter(&bytes, AlfredLimits::default())
                    .map_err(|error| HostError::Protocol(error.to_string()))?;
                Ok((output, response))
            }
            Response::Result {
                request_id: echoed, ..
            } => {
                Self::verify_reply_request_id(&expected_id, Some(&echoed))?;
                Err(HostError::Protocol(
                    "Alfred output is not valid JSON".into(),
                ))
            }
            Response::Error {
                request_id: echoed,
                message,
                code,
                denied,
            } => {
                Self::verify_reply_request_id(&expected_id, echoed.as_deref())?;
                Err(Self::map_error_response(message, code, denied))
            }
            _ => Err(HostError::InvalidFrame),
        }
    }

    pub fn query_persistent_worker(
        &mut self,
        worker_id: impl Into<String>,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<(ScriptOutput, Option<AlfredResponse>), HostError> {
        let request_id = request_id.into();
        let expected_id = request_id.clone();
        match self.request(Request::QueryPersistentWorker {
            worker_id: worker_id.into(),
            request_id,
            spec,
        })? {
            Response::Result {
                request_id: echoed,
                output,
                alfred: Some(value),
            } => {
                Self::verify_reply_request_id(&expected_id, Some(&echoed))?;
                let bytes = serde_json::to_vec(&value)?;
                let response = parse_alfred_filter(&bytes, AlfredLimits::default())
                    .map_err(|error| HostError::Protocol(error.to_string()))?;
                Ok((output, Some(response)))
            }
            Response::Result {
                request_id: echoed,
                output,
                ..
            } => {
                Self::verify_reply_request_id(&expected_id, Some(&echoed))?;
                Ok((output, None))
            }
            Response::Error {
                request_id: echoed,
                message,
                code,
                denied,
            } => {
                Self::verify_reply_request_id(&expected_id, echoed.as_deref())?;
                Err(Self::map_error_response(message, code, denied))
            }
            _ => Err(HostError::InvalidFrame),
        }
    }

    pub fn cancel(&mut self, request_id: impl Into<String>) -> Result<(), HostError> {
        write_frame(
            &mut self.stream,
            self.max_frame_bytes,
            &Request::Cancel {
                request_id: request_id.into(),
            },
        )
    }

    fn result(&mut self, expected_id: &str, request: Request) -> Result<ScriptOutput, HostError> {
        match self.request(request)? {
            Response::Result {
                request_id: echoed,
                output,
                ..
            } => {
                Self::verify_reply_request_id(expected_id, Some(&echoed))?;
                Ok(output)
            }
            Response::Error {
                request_id: echoed,
                message,
                code,
                denied,
            } => {
                Self::verify_reply_request_id(expected_id, echoed.as_deref())?;
                Err(Self::map_error_response(message, code, denied))
            }
            _ => Err(HostError::InvalidFrame),
        }
    }
}
