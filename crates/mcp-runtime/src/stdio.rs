//! Line-delimited JSON-RPC transport for an isolated local MCP child process.

use crate::protocol::{DEFAULT_MAX_FRAME_BYTES, ProtocolError};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::Duration,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StdioError {
    #[error("failed to spawn MCP child: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("MCP child stdin is unavailable")]
    MissingStdin,
    #[error("MCP child stdout is unavailable")]
    MissingStdout,
    #[error("MCP child IO failed: {0}")]
    Io(#[source] std::io::Error),
    #[error("MCP child response timed out after {0:?}")]
    Timeout(Duration),
    #[error("MCP child exited before producing a frame")]
    ChildExited,
    #[error("child response exceeds {limit} bytes")]
    FrameTooLarge { limit: usize },
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
}

#[derive(Clone, Debug)]
pub struct StdioConfig {
    pub program: String,
    pub args: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub timeout: Duration,
    pub max_frame_bytes: usize,
}

impl StdioConfig {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            environment: Vec::new(),
            timeout: Duration::from_secs(30),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    pub fn validate(&self) -> Result<(), StdioError> {
        if self.program.trim().is_empty() || self.max_frame_bytes == 0 {
            return Err(StdioError::Spawn(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid stdio configuration",
            )));
        }
        if self
            .environment
            .iter()
            .any(|(name, _)| name.is_empty() || name.contains('='))
        {
            return Err(StdioError::Spawn(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid environment name",
            )));
        }
        Ok(())
    }
}

pub struct StdioMcpTransport {
    child: Child,
    stdin: ChildStdin,
    responses: Receiver<Result<Vec<u8>, StdioError>>,
    timeout: Duration,
    max_frame_bytes: usize,
}

impl std::fmt::Debug for StdioMcpTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StdioMcpTransport")
            .field("timeout", &self.timeout)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish_non_exhaustive()
    }
}

impl StdioMcpTransport {
    pub fn spawn(config: StdioConfig) -> Result<Self, StdioError> {
        config.validate()?;
        let mut command = Command::new(&config.program);
        command.args(&config.args).env_clear();
        for (name, value) in &config.environment {
            command.env(name, value);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command.spawn().map_err(StdioError::Spawn)?;
        let Some(stdin) = child.stdin.take() else {
            terminate_process_tree(&mut child);
            let _ = child.wait();
            return Err(StdioError::MissingStdin);
        };
        let Some(stdout) = child.stdout.take() else {
            terminate_process_tree(&mut child);
            let _ = child.wait();
            return Err(StdioError::MissingStdout);
        };
        let (sender, responses) = mpsc::channel();
        let max_frame_bytes = config.max_frame_bytes;
        thread::Builder::new()
            .name("sparkflow-mcp-stdio-reader".to_owned())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    match read_bounded_frame(&mut reader, max_frame_bytes) {
                        Ok(None) => {
                            let _ = sender.send(Err(StdioError::ChildExited));
                            break;
                        }
                        Ok(Some(line)) => {
                            if sender.send(Ok(line)).is_err() {
                                break;
                            }
                        }
                        Err(error) => {
                            let _ = sender.send(Err(error));
                            break;
                        }
                    }
                }
            })
            .map_err(|error| {
                terminate_process_tree(&mut child);
                let _ = child.wait();
                StdioError::Spawn(error)
            })?;
        Ok(Self {
            child,
            stdin,
            responses,
            timeout: config.timeout,
            max_frame_bytes,
        })
    }

    pub fn send_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, StdioError> {
        if frame.len() > self.max_frame_bytes {
            return Err(StdioError::FrameTooLarge {
                limit: self.max_frame_bytes,
            });
        }
        self.stdin.write_all(frame).map_err(StdioError::Io)?;
        self.stdin.flush().map_err(StdioError::Io)?;
        match self.responses.recv_timeout(self.timeout) {
            Ok(Err(error @ StdioError::FrameTooLarge { .. })) => {
                terminate_process_tree(&mut self.child);
                let _ = self.child.wait();
                Err(error)
            }
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => {
                terminate_process_tree(&mut self.child);
                let _ = self.child.wait();
                Err(StdioError::Timeout(self.timeout))
            }
            Err(RecvTimeoutError::Disconnected) => Err(StdioError::ChildExited),
        }
    }

    pub fn send_notification(&mut self, frame: &[u8]) -> Result<(), StdioError> {
        if frame.len() > self.max_frame_bytes {
            return Err(StdioError::FrameTooLarge {
                limit: self.max_frame_bytes,
            });
        }
        self.stdin.write_all(frame).map_err(StdioError::Io)?;
        self.stdin.flush().map_err(StdioError::Io)
    }

    pub fn terminate(&mut self) -> Result<(), StdioError> {
        if self.child.try_wait().map_err(StdioError::Io)?.is_none() {
            terminate_process_tree(&mut self.child);
        }
        self.child.wait().map_err(StdioError::Io).map(|_| ())
    }
}

impl Drop for StdioMcpTransport {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            terminate_process_tree(&mut self.child);
            let _ = self.child.wait();
        }
    }
}

fn read_bounded_frame<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, StdioError> {
    let mut frame = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(StdioError::Io)?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Ok(Some(frame))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if frame.len().saturating_add(take) > max_bytes {
            return Err(StdioError::FrameTooLarge { limit: max_bytes });
        }
        frame.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(Some(frame));
        }
    }
}

fn terminate_process_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        if Command::new("kill")
            .args(["-KILL", &format!("-{pid}")])
            .status()
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, io::Cursor, time::Duration};
    use tempfile::tempdir;

    #[cfg(unix)]
    #[test]
    fn local_child_round_trip_and_environment_cleaning() {
        let directory = tempdir().expect("tempdir");
        let script = directory.path().join("mcp.py");
        fs::write(&script, "import os,sys\nfor line in sys.stdin:\n assert 'SECRET' not in os.environ\n sys.stdout.write(line); sys.stdout.flush()\n").expect("script");
        let mut config = StdioConfig::new("python3");
        config.args = vec![script.to_string_lossy().into_owned()];
        config.environment = vec![("PATH".to_owned(), env::var("PATH").unwrap_or_default())];
        config.timeout = Duration::from_secs(3);
        let mut transport = StdioMcpTransport::spawn(config).expect("spawn");
        let response = transport
            .send_frame(
                br#"{"jsonrpc":"2.0","id":1,"method":"ping"}
"#,
            )
            .expect("response");
        assert_eq!(
            response,
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}
"#
        );
        transport.terminate().expect("terminate");
    }

    #[test]
    fn bounded_reader_rejects_unterminated_oversized_frame() {
        let mut reader = Cursor::new(vec![b'x'; 128]);
        assert!(matches!(
            read_bounded_frame(&mut reader, 32),
            Err(StdioError::FrameTooLarge { limit: 32 })
        ));
    }
}
