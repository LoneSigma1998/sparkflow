//! Execution lifetime primitives for workflow nodes.
//!
//! A scope owns the cancellation signal and every resource acquired while a
//! workflow is running.  Cleanup callbacks are deliberately stored in reverse
//! registration order so dependent resources are released before their
//! parents.  The implementation does not rely on a runtime, which keeps the
//! cancellation boundary usable by synchronous and process-backed runners.

use std::{
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const ACTIVE: u8 = 0;
const CLEANED: u8 = 1;

/// Errors produced by scope resource operations.
#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("scope resource operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("workflow execution cancelled")]
    Cancelled,
    #[error("scope cleanup callback panicked")]
    CleanupPanicked,
}

/// A cheap, thread-safe cancellation signal shared by all branches of one
/// workflow execution.
#[derive(Clone, Debug)]
pub struct CancellationToken {
    inner: Arc<CancellationInner>,
}

#[derive(Debug)]
struct CancellationInner {
    cancelled: AtomicBool,
    waiter: Mutex<()>,
    wake: Condvar,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Creates a live token.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(CancellationInner {
                cancelled: AtomicBool::new(false),
                waiter: Mutex::new(()),
                wake: Condvar::new(),
            }),
        }
    }

    /// Broadcasts cancellation to every current and future holder of this
    /// token. Calling it repeatedly is harmless.
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            self.inner.wake.notify_all();
        } else {
            // A waiter may have started between the first notification and a
            // second cancellation call. Re-broadcasting is inexpensive and
            // avoids making cancellation depend on timing.
            self.inner.wake.notify_all();
        }
    }

    /// Returns whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Alias for callers that use the conventional cancellation spelling.
    pub fn cancelled(&self) -> bool {
        self.is_cancelled()
    }

    /// Returns an error when the caller must stop work.
    pub fn check(&self) -> Result<(), ScopeError> {
        if self.is_cancelled() {
            Err(ScopeError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Blocks until cancellation is requested. The method handles a poisoned
    /// waiter mutex by recovering its guard because cancellation is a safety
    /// boundary and must remain observable after an unrelated panic.
    pub fn wait(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut guard = self
            .inner
            .waiter
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !self.is_cancelled() {
            guard = self
                .inner
                .wake
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Returns another handle for the same cancellation domain.
    pub fn child_token(&self) -> Self {
        self.clone()
    }
}

/// A scope cleanup callback. It is intentionally one-shot.
type Cleanup = Box<dyn FnOnce() + Send + 'static>;

struct ScopeInner {
    id: String,
    cancellation: CancellationToken,
    cleanup: Mutex<Vec<Cleanup>>,
    state: AtomicU8,
}

impl std::fmt::Debug for ScopeInner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScopeInner")
            .field("cancelled", &self.cancellation.is_cancelled())
            .field("state", &self.state.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

/// Thread-safe owner of temporary resources and cancellation state.
#[derive(Clone, Debug)]
pub struct EffectScope {
    inner: Arc<ScopeInner>,
}

impl Default for EffectScope {
    fn default() -> Self {
        Self::new()
    }
}

impl EffectScope {
    /// Creates an active scope with a fresh cancellation domain.
    pub fn new() -> Self {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self::with_id(format!("scope-{sequence}"))
    }

    /// Creates a scope with a caller-supplied stable identifier.
    pub fn with_id(id: impl Into<String>) -> Self {
        Self::with_token_and_id(CancellationToken::new(), id.into())
    }

    /// Creates a scope that shares an existing cancellation domain.
    pub fn with_token(cancellation: CancellationToken) -> Self {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self::with_token_and_id(cancellation, format!("scope-{sequence}"))
    }

    /// Creates a scope with both a shared cancellation domain and a stable id.
    pub fn with_token_and_id(cancellation: CancellationToken, id: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(ScopeInner {
                id: id.into(),
                cancellation,
                cleanup: Mutex::new(Vec::new()),
                state: AtomicU8::new(ACTIVE),
            }),
        }
    }

    /// Returns a cloneable token for node runners and downstream branches.
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    /// Returns the stable identifier for this scope.
    pub fn id(&self) -> &str {
        self.inner.id.as_str()
    }

    /// Alias retained for callers that use the shorter name.
    pub fn token(&self) -> CancellationToken {
        self.cancellation_token()
    }

    /// Requests cancellation and immediately releases scope-owned resources.
    /// Cleanup remains idempotent, so a later `finish` or `Drop` is harmless.
    pub fn cancel(&self) {
        self.inner.cancellation.cancel();
        let _ = self.cleanup();
    }

    /// Returns whether this scope has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancellation.is_cancelled()
    }

    /// Alias for [`Self::is_cancelled`].
    pub fn cancelled(&self) -> bool {
        self.is_cancelled()
    }

    /// Registers a one-shot cleanup callback. Callbacks execute in strict LIFO
    /// order. If registration races with scope completion, the callback runs
    /// synchronously instead of being leaked.
    pub fn register_cleanup<F, R>(&self, callback: F) -> Result<(), ScopeError>
    where
        F: FnOnce() -> R + Send + 'static,
    {
        let callback: Cleanup = Box::new(move || {
            let _ = callback();
        });
        let mut pending = Some(callback);
        let mut clean_now = false;
        {
            let mut callbacks = self
                .inner
                .cleanup
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if self.inner.state.load(Ordering::Acquire) == ACTIVE {
                if let Some(callback) = pending.take() {
                    callbacks.push(callback);
                }
            } else {
                clean_now = true;
            }
        }
        if clean_now && let Some(callback) = pending.take() {
            run_cleanup(callback)?;
        }
        Ok(())
    }

    /// Registers an existing path for deletion during cleanup. Missing paths
    /// are accepted because the owner may have already closed the resource.
    pub fn track_temp_file(&self, path: impl AsRef<Path>) -> Result<(), ScopeError> {
        let path = path.as_ref().to_path_buf();
        self.register_cleanup(move || {
            remove_path_if_present(&path);
        })
    }

    /// Alias for [`Self::track_temp_file`].
    pub fn register_temp_file(&self, path: impl AsRef<Path>) -> Result<(), ScopeError> {
        self.track_temp_file(path)
    }

    /// Creates a uniquely named file in the platform temporary directory and
    /// tracks it for deletion. The file is created before the path is returned,
    /// making the side effect observable and race-safe for callers.
    pub fn create_temp_file(&self, prefix: impl AsRef<str>) -> Result<PathBuf, ScopeError> {
        let prefix = sanitize_prefix(prefix.as_ref());
        let root = std::env::temp_dir();
        let pid = std::process::id();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |duration| duration.as_nanos());
        for _ in 0..64 {
            let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!("sparkflow-{prefix}-{pid}-{now}-{sequence}.tmp"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    drop(file);
                    if let Err(error) = self.track_temp_file(&path) {
                        remove_path_if_present(&path);
                        return Err(error);
                    }
                    return Ok(path);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(ScopeError::Io(error)),
            }
        }
        Err(ScopeError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique workflow temporary file",
        )))
    }

    /// Releases all resources once. Every callback is attempted even if a
    /// previous callback panics. A panic is reported after the remaining stack
    /// has been drained.
    pub fn cleanup(&self) -> Result<(), ScopeError> {
        if self
            .inner
            .state
            .compare_exchange(ACTIVE, CLEANED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let callbacks = {
            let mut guard = self
                .inner
                .cleanup
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let mut panicked = false;
        for callback in callbacks.into_iter().rev() {
            if run_cleanup(callback).is_err() {
                panicked = true;
            }
        }
        if panicked {
            Err(ScopeError::CleanupPanicked)
        } else {
            Ok(())
        }
    }

    /// Explicit completion hook. It is an alias for [`Self::cleanup`].
    pub fn finish(&self) -> Result<(), ScopeError> {
        self.cleanup()
    }

    /// Alias for [`Self::cleanup`].
    pub fn cleanup_now(&self) -> Result<(), ScopeError> {
        self.cleanup()
    }
}

impl Drop for EffectScope {
    fn drop(&mut self) {
        // Arc ownership makes this cheap for branch clones and ensures the
        // final scope handle performs cleanup even when a caller forgets to
        // call `finish` after an error.
        if Arc::strong_count(&self.inner) == 1 {
            let _ = self.cleanup();
        }
    }
}

fn run_cleanup(callback: Cleanup) -> Result<(), ScopeError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback)) {
        Ok(()) => Ok(()),
        Err(_) => Err(ScopeError::CleanupPanicked),
    }
}

fn remove_path_if_present(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            // A path may be a directory supplied by a process-backed runner.
            // Best-effort recursive removal is still bounded to the explicitly
            // registered path and keeps cleanup useful on both platforms.
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn sanitize_prefix(prefix: &str) -> String {
    let mut result = String::with_capacity(prefix.len().min(48));
    for character in prefix.chars().take(48) {
        if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
            result.push(character);
        } else {
            result.push('_');
        }
    }
    if result.is_empty() {
        "resource".to_owned()
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, thread};

    #[test]
    fn cancellation_is_broadcast() {
        let token = CancellationToken::new();
        let child = token.child_token();
        let worker = thread::spawn(move || {
            child.wait();
            child.is_cancelled()
        });
        token.cancel();
        assert!(worker.join().is_ok_and(|cancelled| cancelled));
    }

    #[test]
    fn callbacks_are_lifo_and_temp_files_are_real() {
        let scope = EffectScope::new();
        let order = Arc::new(Mutex::new(Vec::new()));
        let first = Arc::clone(&order);
        assert!(
            scope
                .register_cleanup(move || {
                    if let Ok(mut values) = first.lock() {
                        values.push(1);
                    }
                })
                .is_ok()
        );
        let second = Arc::clone(&order);
        assert!(
            scope
                .register_cleanup(move || {
                    if let Ok(mut values) = second.lock() {
                        values.push(2);
                    }
                })
                .is_ok()
        );
        let path = scope.create_temp_file("scope-test").expect("test file");
        assert!(path.is_file());
        assert!(scope.finish().is_ok());
        assert!(!path.exists());
        assert_eq!(
            order.lock().map(|values| values.clone()).ok(),
            Some(vec![2, 1])
        );
    }

    #[test]
    fn drop_cleans_without_explicit_finish() {
        let path = {
            let scope = EffectScope::new();
            scope.create_temp_file("drop-test").expect("test file")
        };
        assert!(!path.exists());
    }
}
