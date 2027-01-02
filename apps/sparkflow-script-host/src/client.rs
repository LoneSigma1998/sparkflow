use super::helpers::{read_frame, write_frame};
use super::transport::HostStream;
use super::{
    AUTHORIZATION_DENIED_CODE, AlfredResponse, HANDSHAKE_TIMEOUT, HostError, MAX_FRAME_BYTES,
    Request, Response, ScriptOutput, ScriptSpec,
};
use sparkflow_script_runtime::{AlfredLimits, parse_alfred_filter};
use std::path::Path;

#[derive(Debug)]
pub struct ScriptHostClient {
    stream: HostStream,
    max_frame_bytes: usize,
}

impl ScriptHostClient {
    pub fn connect(path: impl AsRef<Path>, token: &str) -> Result<Self, HostError> {
        let mut stream = HostStream::connect(path.as_ref())?;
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
        } else {
            HostError::Execution(message)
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
        self.result(Request::RunOneshot {
            request_id: request_id.into(),
            spec,
        })
    }

    pub fn query_alfred_filter(
        &mut self,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<(ScriptOutput, AlfredResponse), HostError> {
        match self.request(Request::QueryAlfredFilter {
            request_id: request_id.into(),
            spec,
        })? {
            Response::Result {
                output,
                alfred: Some(value),
                ..
            } => {
                let bytes = serde_json::to_vec(&value)?;
                let response = parse_alfred_filter(&bytes, AlfredLimits::default())
                    .map_err(|error| HostError::Protocol(error.to_string()))?;
                Ok((output, response))
            }
            Response::Result { .. } => Err(HostError::Protocol(
                "Alfred output is not valid JSON".into(),
            )),
            Response::Error {
                message,
                code,
                denied,
                ..
            } => Err(Self::map_error_response(message, code, denied)),
            _ => Err(HostError::InvalidFrame),
        }
    }

    pub fn query_persistent_worker(
        &mut self,
        worker_id: impl Into<String>,
        request_id: impl Into<String>,
        spec: ScriptSpec,
    ) -> Result<(ScriptOutput, Option<AlfredResponse>), HostError> {
        match self.request(Request::QueryPersistentWorker {
            worker_id: worker_id.into(),
            request_id: request_id.into(),
            spec,
        })? {
            Response::Result {
                output,
                alfred: Some(value),
                ..
            } => {
                let bytes = serde_json::to_vec(&value)?;
                let response = parse_alfred_filter(&bytes, AlfredLimits::default())
                    .map_err(|error| HostError::Protocol(error.to_string()))?;
                Ok((output, Some(response)))
            }
            Response::Result { output, .. } => Ok((output, None)),
            Response::Error {
                message,
                code,
                denied,
                ..
            } => Err(Self::map_error_response(message, code, denied)),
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

    fn result(&mut self, request: Request) -> Result<ScriptOutput, HostError> {
        match self.request(request)? {
            Response::Result { output, .. } => Ok(output),
            Response::Error {
                message,
                code,
                denied,
                ..
            } => Err(Self::map_error_response(message, code, denied)),
            _ => Err(HostError::InvalidFrame),
        }
    }
}
