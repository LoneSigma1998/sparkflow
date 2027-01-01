//! Crash-self-healing client for the isolated helper process.
//!
//! The supervisor owns reconnect policy and the lifecycle of the local socket.
//! A transport implementation only needs to provide a heartbeat and a graceful
//! shutdown operation, so the same policy works for Unix sockets and the
//! reserved Windows named-pipe implementation.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

const DEFAULT_INITIAL_BACKOFF_MS: u64 = 25;
const DEFAULT_MAX_BACKOFF_MS: u64 = 2_000;
const DEFAULT_MAX_ATTEMPTS: usize = 5;
const MAX_RECONNECT_ATTEMPTS: usize = 32;

/// Exponential reconnect policy with a finite retry bound.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconnectPolicy {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub max_attempts: usize,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: DEFAULT_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }
}

impl ReconnectPolicy {
    /// Delay before a zero-based retry attempt.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: usize) -> Duration {
        let initial = self.initial_backoff_ms.min(self.max_backoff_ms);
        let exponent = attempt.min(63) as u32;
        let multiplier = 1_u64.checked_shl(exponent).unwrap_or(u64::MAX);
        let millis = initial.saturating_mul(multiplier).min(self.max_backoff_ms);
        Duration::from_millis(millis)
    }
}

/// Health state returned by [`SupervisorClient::heartbeat`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthStatus {
    Healthy,
    Unhealthy,
    Disconnected,
}

/// Errors surfaced by connection, retry, and socket cleanup operations.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum SupervisorError {
    #[error("helper connection failed: {0}")]
    Connection(String),
    #[error("helper transport failed: {0}")]
    Transport(String),
    #[error("helper reconnect attempts exhausted after {attempts} attempts: {last_error}")]
    ReconnectExhausted { attempts: usize, last_error: String },
    #[error("helper reconnect cancelled after {attempts} attempts")]
    ReconnectCancelled { attempts: usize },
    #[error("socket cleanup failed for {path}: {message}")]
    Cleanup { path: PathBuf, message: String },
}

/// Transport used by [`SupervisorClient`].
pub trait SupervisorTransport: Send {
    fn heartbeat(&mut self) -> Result<(), String>;
    fn graceful_shutdown(&mut self) -> Result<(), String>;
}

/// Factory for reconnecting transports.
pub trait SupervisorConnector: Send + Sync {
    fn connect(&self, socket_path: &Path) -> Result<Box<dyn SupervisorTransport>, String>;
}

/// Cooperative cancellation for reconnect attempts and backoff sleeps.
#[derive(Clone, Debug, Default)]
pub struct ReconnectCancellation(Arc<AtomicBool>);

impl ReconnectCancellation {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Reconnecting helper client owned by the bar process.
pub struct SupervisorClient<C> {
    socket_path: PathBuf,
    connector: C,
    policy: ReconnectPolicy,
    connection: Option<Box<dyn SupervisorTransport>>,
    cleanup_on_drop: bool,
}

impl<C> std::fmt::Debug for SupervisorClient<C>
where
    C: std::fmt::Debug,
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupervisorClient")
            .field("socket_path", &self.socket_path)
            .field("connector", &self.connector)
            .field("policy", &self.policy)
            .field("connected", &self.connection.is_some())
            .field("cleanup_on_drop", &self.cleanup_on_drop)
            .finish()
    }
}

impl<C> SupervisorClient<C>
where
    C: SupervisorConnector,
{
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, connector: C) -> Self {
        Self {
            socket_path: socket_path.into(),
            connector,
            policy: ReconnectPolicy::default(),
            connection: None,
            cleanup_on_drop: false,
        }
    }

    #[must_use]
    pub fn with_policy(
        socket_path: impl Into<PathBuf>,
        connector: C,
        policy: ReconnectPolicy,
    ) -> Self {
        let mut client = Self::new(socket_path, connector);
        client.policy = policy;
        client
    }

    /// Do not unlink the path on drop.  This is useful when a caller shares a
    /// socket with another owner and still wants the supervisor's retry logic.
    #[must_use]
    pub fn without_socket_cleanup(mut self) -> Self {
        self.cleanup_on_drop = false;
        self
    }

    #[must_use]
    pub fn with_socket_cleanup(mut self) -> Self {
        self.cleanup_on_drop = true;
        self
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connection.is_some()
    }

    /// Try to connect once without sleeping.
    pub fn connect_once(&mut self) -> Result<(), SupervisorError> {
        let connection = self
            .connector
            .connect(&self.socket_path)
            .map_err(SupervisorError::Connection)?;
        self.connection = Some(connection);
        Ok(())
    }

    /// Reconnect with bounded exponential backoff.
    pub fn reconnect(&mut self) -> Result<(), SupervisorError> {
        self.reconnect_with_cancel(&ReconnectCancellation::new())
    }

    /// Reconnect with bounded exponential backoff and cooperative cancellation.
    pub fn reconnect_with_cancel(
        &mut self,
        cancellation: &ReconnectCancellation,
    ) -> Result<(), SupervisorError> {
        self.connection = None;
        let attempts_limit = self.policy.max_attempts.clamp(1, MAX_RECONNECT_ATTEMPTS);
        let mut last_error = String::from("no connection attempt was made");
        for attempt in 0..attempts_limit {
            if cancellation.is_cancelled() {
                return Err(SupervisorError::ReconnectCancelled { attempts: attempt });
            }
            if attempt > 0 {
                let delay = self.policy.delay_for_attempt(attempt - 1);
                let started = Instant::now();
                while started.elapsed() < delay {
                    if cancellation.is_cancelled() {
                        return Err(SupervisorError::ReconnectCancelled { attempts: attempt });
                    }
                    thread::sleep(
                        delay
                            .saturating_sub(started.elapsed())
                            .min(Duration::from_millis(10)),
                    );
                }
            }
            match self.connect_once() {
                Ok(()) => return Ok(()),
                Err(SupervisorError::Connection(message)) => last_error = message,
                Err(error) => last_error = error.to_string(),
            }
        }
        Err(SupervisorError::ReconnectExhausted {
            attempts: attempts_limit,
            last_error,
        })
    }

    /// Check the helper process and discard a dead connection.
    pub fn heartbeat(&mut self) -> HealthStatus {
        let Some(connection) = self.connection.as_mut() else {
            return HealthStatus::Disconnected;
        };
        match connection.heartbeat() {
            Ok(()) => HealthStatus::Healthy,
            Err(_) => {
                self.connection = None;
                HealthStatus::Unhealthy
            }
        }
    }

    /// Gracefully close the client transport. The helper owns its server
    /// socket, so a client shutdown never unlinks that active endpoint.
    pub fn graceful_shutdown(&mut self) -> Result<(), SupervisorError> {
        let transport_result = self.connection.as_mut().map(|connection| {
            connection
                .graceful_shutdown()
                .map_err(SupervisorError::Transport)
        });
        self.connection = None;
        transport_result.unwrap_or(Ok(()))
    }
}

impl<C> SupervisorClient<C> {
    /// Remove a Unix socket path when it exists. Named-pipe backends can use
    /// the same method and report `NotFound` after their own close operation.
    pub fn cleanup_socket(path: &Path) -> Result<(), SupervisorError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(SupervisorError::Cleanup {
                    path: path.to_path_buf(),
                    message: error.to_string(),
                });
            }
        };
        #[cfg(unix)]
        if !std::os::unix::fs::FileTypeExt::is_socket(&metadata.file_type()) {
            return Err(SupervisorError::Cleanup {
                path: path.to_path_buf(),
                message: "refusing to remove a non-socket path".to_owned(),
            });
        }
        #[cfg(not(unix))]
        let _ = metadata;
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(SupervisorError::Cleanup {
                        path: path.to_path_buf(),
                        message: "refusing to remove an active server socket".to_owned(),
                    });
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::NotFound
                            | io::ErrorKind::InvalidInput
                    ) => {}
                Err(error) => {
                    return Err(SupervisorError::Cleanup {
                        path: path.to_path_buf(),
                        message: format!("socket activity probe failed: {error}"),
                    });
                }
            }
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(SupervisorError::Cleanup {
                path: path.to_path_buf(),
                message: error.to_string(),
            }),
        }
    }
}

impl<C> Drop for SupervisorClient<C> {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            if let Some(mut connection) = self.connection.take() {
                let _ = connection.graceful_shutdown();
            }
            let _ = Self::cleanup_socket(&self.socket_path);
        }
    }
}

/// A connector backed by a caller-provided closure, convenient for tests and
/// for the concrete IPC client without requiring another adapter type.
pub struct FnConnector<F>(pub F);

impl<F, T> SupervisorConnector for FnConnector<F>
where
    F: Fn(&Path) -> Result<T, String> + Send + Sync,
    T: SupervisorTransport + 'static,
{
    fn connect(&self, socket_path: &Path) -> Result<Box<dyn SupervisorTransport>, String> {
        (self.0)(socket_path).map(|transport| Box::new(transport) as Box<dyn SupervisorTransport>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Debug)]
    struct MockTransport {
        heartbeat_ok: bool,
        shutdowns: Arc<Mutex<usize>>,
    }

    impl SupervisorTransport for MockTransport {
        fn heartbeat(&mut self) -> Result<(), String> {
            if self.heartbeat_ok {
                Ok(())
            } else {
                Err("helper is down".into())
            }
        }

        fn graceful_shutdown(&mut self) -> Result<(), String> {
            if let Ok(mut shutdowns) = self.shutdowns.lock() {
                *shutdowns += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn reconnect_uses_bounded_attempts_and_eventually_connects() {
        let calls = Arc::new(Mutex::new(0_usize));
        let calls_for_connector = Arc::clone(&calls);
        let connector = FnConnector(move |_path: &Path| {
            let mut count = calls_for_connector
                .lock()
                .map_err(|_| "poisoned mutex".to_owned())?;
            *count += 1;
            if *count < 3 {
                Err("not ready".to_owned())
            } else {
                Ok(MockTransport {
                    heartbeat_ok: true,
                    shutdowns: Arc::new(Mutex::new(0)),
                })
            }
        });
        let mut client = SupervisorClient::with_policy(
            "/tmp/sparkflow-helper-test.sock",
            connector,
            ReconnectPolicy {
                initial_backoff_ms: 0,
                max_backoff_ms: 0,
                max_attempts: 3,
            },
        );
        assert!(client.reconnect().is_ok());
        assert_eq!(client.heartbeat(), HealthStatus::Healthy);
        assert_eq!(*calls.lock().expect("calls mutex"), 3);
    }

    #[test]
    fn heartbeat_drops_unhealthy_connection() {
        let connector = FnConnector(|_path: &Path| {
            Ok(MockTransport {
                heartbeat_ok: false,
                shutdowns: Arc::new(Mutex::new(0)),
            })
        });
        let mut client = SupervisorClient::new("/tmp/sparkflow-helper-test.sock", connector);
        assert!(client.connect_once().is_ok());
        assert_eq!(client.heartbeat(), HealthStatus::Unhealthy);
        assert_eq!(client.heartbeat(), HealthStatus::Disconnected);
    }

    #[test]
    fn graceful_shutdown_does_not_remove_regular_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        std::fs::write(&path, b"socket placeholder").expect("placeholder");
        let shutdowns = Arc::new(Mutex::new(0));
        let shutdowns_for_connector = Arc::clone(&shutdowns);
        let connector = FnConnector(move |_path: &Path| {
            Ok(MockTransport {
                heartbeat_ok: true,
                shutdowns: Arc::clone(&shutdowns_for_connector),
            })
        });
        let mut client = SupervisorClient::new(&path, connector);
        client.connect_once().expect("connect");
        assert!(client.graceful_shutdown().is_ok());
        assert!(path.exists());
        assert_eq!(*shutdowns.lock().expect("shutdown mutex"), 1);
    }

    #[test]
    fn drop_preserves_regular_file_by_default() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        std::fs::write(&path, b"socket placeholder").expect("placeholder");
        let connector = FnConnector(|_path: &Path| {
            Ok(MockTransport {
                heartbeat_ok: true,
                shutdowns: Arc::new(Mutex::new(0)),
            })
        });
        {
            let mut client = SupervisorClient::new(&path, connector);
            client.connect_once().expect("connect");
        }
        assert!(path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_refuses_active_socket_path() {
        use std::os::unix::net::UnixListener;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        let _listener = UnixListener::bind(&path).expect("socket");
        let connector = FnConnector(|_path: &Path| {
            Ok(MockTransport {
                heartbeat_ok: true,
                shutdowns: Arc::new(Mutex::new(0)),
            })
        });
        let mut client = SupervisorClient::new(&path, connector);
        client.connect_once().expect("connect");
        assert!(SupervisorClient::<()>::cleanup_socket(&path).is_err());
        assert!(path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn drop_preserves_active_socket_when_cleanup_requested() {
        use std::os::unix::net::UnixListener;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("helper.sock");
        let _listener = UnixListener::bind(&path).expect("socket");
        let connector = FnConnector(|_path: &Path| {
            Ok(MockTransport {
                heartbeat_ok: true,
                shutdowns: Arc::new(Mutex::new(0)),
            })
        });
        {
            let mut client = SupervisorClient::new(&path, connector).with_socket_cleanup();
            client.connect_once().expect("connect");
        }
        assert!(path.exists());
    }
}
