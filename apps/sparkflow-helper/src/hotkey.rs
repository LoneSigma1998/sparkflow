//! Global hot-key lease arbitration and operating-system backend abstractions.
//!
//! The registry owns the policy that prevents silent hot-key takeover. A
//! workspace lease may intentionally shadow a global lease for that workspace,
//! while two leases at the same scope always conflict.

#[cfg(target_os = "macos")]
use crate::focus_and_selection::AccessibilityPermission;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Maximum number of simultaneous process-local leases.
pub const MAX_HOTKEY_LEASES: usize = 1_024;

/// A normalized, platform-neutral key chord.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hotkey {
    /// Modifier names are normalized to lower case and sorted.
    pub modifiers: Vec<String>,
    /// The logical key, normalized to upper case for ASCII keys.
    pub key: String,
}

/// Compatibility alias used by callers that prefer the term "chord".
pub type HotkeyChord = Hotkey;

impl Hotkey {
    pub fn new<I, S>(modifiers: I, key: impl Into<String>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut modifiers: Vec<String> = modifiers
            .into_iter()
            .map(|modifier| normalize_modifier(&modifier.into()))
            .filter(|modifier| !modifier.is_empty())
            .collect();
        modifiers.sort();
        modifiers.dedup();
        Self {
            modifiers,
            key: key.into().trim().to_ascii_uppercase(),
        }
    }

    pub fn parse(value: &str) -> Result<Self, HotkeyError> {
        let value = value.trim();
        if value.is_empty()
            || value.starts_with('+')
            || value.ends_with('+')
            || value.contains("++")
        {
            return Err(HotkeyError::InvalidHotkey);
        }
        let parts: Vec<&str> = value.split('+').map(str::trim).collect();
        if parts.iter().any(|part| part.is_empty()) {
            return Err(HotkeyError::InvalidHotkey);
        }
        let key = parts.last().copied().ok_or(HotkeyError::InvalidHotkey)?;
        let hotkey = Self::new(parts[..parts.len() - 1].iter().copied(), key);
        if hotkey.modifiers.is_empty() && !is_function_key(&hotkey.key) {
            return Err(HotkeyError::InvalidHotkey);
        }
        Ok(hotkey)
    }
}

fn normalize_modifier(modifier: &str) -> String {
    match modifier.trim().to_ascii_lowercase().as_str() {
        "cmd" | "command" | "meta" => "cmd".to_owned(),
        "opt" | "option" | "alt" => "opt".to_owned(),
        "ctrl" | "control" => "ctrl".to_owned(),
        other => other.to_owned(),
    }
}

fn is_function_key(key: &str) -> bool {
    let Some(number) = key
        .strip_prefix('F')
        .and_then(|value| value.parse::<u8>().ok())
    else {
        return false;
    };
    (1..=24).contains(&number)
}

impl fmt::Display for Hotkey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.modifiers.is_empty() {
            return formatter.write_str(&self.key);
        }
        formatter.write_str(&self.modifiers.join("+"))?;
        formatter.write_str("+")?;
        formatter.write_str(&self.key)
    }
}

/// Scope at which a lease applies. Workspace leases shadow global leases.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HotkeyScope {
    Global,
    Workspace(String),
}

impl HotkeyScope {
    pub fn workspace(id: impl Into<String>) -> Self {
        Self::Workspace(id.into())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HotkeyError {
    #[error("invalid hotkey")]
    InvalidHotkey,
    #[error("hotkey is already leased at this scope")]
    Conflict,
    #[error("hotkey lease table is full")]
    TooManyLeases,
    #[error("hotkey lease does not belong to this registry")]
    UnknownLease,
    #[error("hotkey registry lock is poisoned")]
    RegistryPoisoned,
    #[error("operating-system hotkey backend is unavailable")]
    Unsupported,
    #[error("accessibility permission is denied")]
    PermissionDenied,
    #[error("operating-system backend error: {0}")]
    Backend(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotkeyOwner {
    pub lease_id: u64,
    pub owner: String,
}

#[derive(Debug)]
struct RegistryState {
    leases: HashMap<(HotkeyScope, Hotkey), HotkeyOwner>,
}

/// Process-local, thread-safe lease table.
#[derive(Clone, Debug)]
pub struct HotkeyLeaseRegistry {
    state: Arc<Mutex<RegistryState>>,
    next_id: Arc<AtomicU64>,
}

impl Default for HotkeyLeaseRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl HotkeyLeaseRegistry {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(RegistryState {
                leases: HashMap::new(),
            })),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Registers a lease. Global and workspace scopes may coexist by design.
    pub fn register(
        &self,
        scope: HotkeyScope,
        hotkey: Hotkey,
        owner: impl Into<String>,
    ) -> Result<HotkeyLease, HotkeyError> {
        if hotkey.key.is_empty() {
            return Err(HotkeyError::InvalidHotkey);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| HotkeyError::RegistryPoisoned)?;
        let key = (scope.clone(), hotkey.clone());
        if state.leases.contains_key(&key) {
            return Err(HotkeyError::Conflict);
        }
        if state.leases.len() >= MAX_HOTKEY_LEASES {
            return Err(HotkeyError::TooManyLeases);
        }
        let lease_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        state.leases.insert(
            key,
            HotkeyOwner {
                lease_id,
                owner: owner.into(),
            },
        );
        Ok(HotkeyLease {
            registry: self.clone(),
            lease_id,
            scope,
            hotkey,
            released: false,
        })
    }

    /// Alias used by callers that treat lease acquisition as an install.
    pub fn install(
        &self,
        scope: HotkeyScope,
        hotkey: Hotkey,
        owner: impl Into<String>,
    ) -> Result<HotkeyLease, HotkeyError> {
        self.register(scope, hotkey, owner)
    }

    fn release_internal(
        &self,
        scope: &HotkeyScope,
        hotkey: &Hotkey,
        lease_id: u64,
    ) -> Result<(), HotkeyError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| HotkeyError::RegistryPoisoned)?;
        let key = (scope.clone(), hotkey.clone());
        match state.leases.get(&key) {
            Some(owner) if owner.lease_id == lease_id => {
                state.leases.remove(&key);
                Ok(())
            }
            _ => Err(HotkeyError::UnknownLease),
        }
    }

    pub fn release(&self, lease: HotkeyLease) -> Result<(), HotkeyError> {
        lease.release()
    }

    /// Resolves the active owner, preferring an exact workspace lease over the
    /// global lease. A missing workspace has the same behaviour as global scope.
    pub fn resolve(&self, workspace: Option<&str>, hotkey: &Hotkey) -> Option<HotkeyOwner> {
        let state = self.state.lock().ok()?;
        if let Some(workspace) = workspace
            && let Some(owner) = state
                .leases
                .get(&(HotkeyScope::Workspace(workspace.to_owned()), hotkey.clone()))
        {
            return Some(owner.clone());
        }
        state
            .leases
            .get(&(HotkeyScope::Global, hotkey.clone()))
            .cloned()
    }

    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |state| state.leases.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn count_for(&self, hotkey: &Hotkey) -> Result<usize, HotkeyError> {
        let state = self
            .state
            .lock()
            .map_err(|_| HotkeyError::RegistryPoisoned)?;
        Ok(state
            .leases
            .keys()
            .filter(|(_, candidate)| candidate == hotkey)
            .count())
    }
}

/// RAII lease. Dropping it releases the key, preventing stale ownership after
/// a client crash or graceful shutdown.
pub struct HotkeyLease {
    registry: HotkeyLeaseRegistry,
    lease_id: u64,
    scope: HotkeyScope,
    hotkey: Hotkey,
    released: bool,
}

impl fmt::Debug for HotkeyLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HotkeyLease")
            .field("lease_id", &self.lease_id)
            .field("scope", &self.scope)
            .field("hotkey", &self.hotkey)
            .field("released", &self.released)
            .finish()
    }
}

impl HotkeyLease {
    pub fn id(&self) -> u64 {
        self.lease_id
    }

    pub fn scope(&self) -> &HotkeyScope {
        &self.scope
    }

    pub fn hotkey(&self) -> &Hotkey {
        &self.hotkey
    }

    pub fn release(mut self) -> Result<(), HotkeyError> {
        if self.released {
            return Ok(());
        }
        let result = self
            .registry
            .release_internal(&self.scope, &self.hotkey, self.lease_id);
        if result.is_ok() {
            self.released = true;
        }
        result
    }
}

impl Drop for HotkeyLease {
    fn drop(&mut self) {
        if !self.released {
            let _ = self
                .registry
                .release_internal(&self.scope, &self.hotkey, self.lease_id);
            self.released = true;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotkeyEvent {
    pub hotkey: Hotkey,
    pub timestamp_ms: u64,
}

/// OS-specific event registration boundary. Implementations must perform their
/// permission preflight before installing any global event tap.
pub trait OsHotkeyBackend: Send {
    fn preflight(&self) -> Result<(), HotkeyError>;
    fn check_permissions(&self) -> Result<(), HotkeyError> {
        self.preflight()
    }
    fn register(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError>;
    fn unregister(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError>;
    fn next_event(&mut self) -> Result<Option<HotkeyEvent>, HotkeyError>;
}

/// Compile-safe macOS backend facade. A production AppKit/CGEventTap adapter
/// can implement the same trait without changing the helper protocol.
#[derive(Debug)]
pub struct MacOsHotkeyBackend {
    accessibility_override: Option<bool>,
    registered: HashSet<Hotkey>,
    events: VecDeque<HotkeyEvent>,
}

impl Default for MacOsHotkeyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsHotkeyBackend {
    pub fn new() -> Self {
        Self {
            accessibility_override: None,
            registered: HashSet::new(),
            events: VecDeque::with_capacity(256),
        }
    }

    pub fn with_accessibility_permission(granted: bool) -> Self {
        let mut backend = Self::new();
        backend.accessibility_override = Some(granted);
        backend
    }

    pub fn set_accessibility_permission(&mut self, granted: bool) {
        self.accessibility_override = Some(granted);
    }

    pub fn dispatch_event(&mut self, event: HotkeyEvent) {
        if self.events.len() == 256 {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}

impl OsHotkeyBackend for MacOsHotkeyBackend {
    fn preflight(&self) -> Result<(), HotkeyError> {
        if let Some(granted) = self.accessibility_override {
            return if granted {
                Ok(())
            } else {
                Err(HotkeyError::PermissionDenied)
            };
        }
        #[cfg(target_os = "macos")]
        {
            match crate::macos::accessibility_permission() {
                AccessibilityPermission::Granted => Ok(()),
                AccessibilityPermission::Denied => Err(HotkeyError::PermissionDenied),
                AccessibilityPermission::Unknown => Err(HotkeyError::Unsupported),
            }
        }
        #[cfg(not(target_os = "macos"))]
        Ok(())
    }

    fn register(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError> {
        self.preflight()?;
        if self.registered.insert(hotkey.clone()) {
            Ok(())
        } else {
            Err(HotkeyError::Conflict)
        }
    }

    fn unregister(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError> {
        self.registered.remove(hotkey);
        Ok(())
    }

    fn next_event(&mut self) -> Result<Option<HotkeyEvent>, HotkeyError> {
        self.preflight()?;
        Ok(self.events.pop_front())
    }
}

/// Deterministic backend for unit and integration tests.
#[derive(Debug)]
pub struct MockOsBackend {
    accessibility_granted: bool,
    registered: HashSet<Hotkey>,
    events: VecDeque<HotkeyEvent>,
}

pub type MockOsHotkeyBackend = MockOsBackend;

impl Default for MockOsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockOsBackend {
    pub fn new() -> Self {
        Self {
            accessibility_granted: true,
            registered: HashSet::new(),
            events: VecDeque::with_capacity(256),
        }
    }

    pub fn set_accessibility_permission(&mut self, granted: bool) {
        self.accessibility_granted = granted;
    }

    pub fn emit(&mut self, event: HotkeyEvent) {
        if self.events.len() == 256 {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    pub fn dispatch_event(&mut self, event: HotkeyEvent) {
        self.emit(event);
    }

    pub fn is_registered(&self, hotkey: &Hotkey) -> bool {
        self.registered.contains(hotkey)
    }
}

impl OsHotkeyBackend for MockOsBackend {
    fn preflight(&self) -> Result<(), HotkeyError> {
        if self.accessibility_granted {
            Ok(())
        } else {
            Err(HotkeyError::PermissionDenied)
        }
    }

    fn register(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError> {
        self.preflight()?;
        if !self.registered.insert(hotkey.clone()) {
            return Err(HotkeyError::Conflict);
        }
        Ok(())
    }

    fn unregister(&mut self, hotkey: &Hotkey) -> Result<(), HotkeyError> {
        self.registered.remove(hotkey);
        Ok(())
    }

    fn next_event(&mut self) -> Result<Option<HotkeyEvent>, HotkeyError> {
        self.preflight()?;
        Ok(self.events.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command_p() -> Hotkey {
        Hotkey::new(["cmd"], "p")
    }

    #[test]
    fn duplicate_scope_is_rejected_and_drop_releases() {
        let registry = HotkeyLeaseRegistry::new();
        let first = registry
            .register(HotkeyScope::Global, command_p(), "one")
            .expect("lease");
        assert!(matches!(
            registry.register(HotkeyScope::Global, command_p(), "two"),
            Err(HotkeyError::Conflict)
        ));
        drop(first);
        assert!(
            registry
                .register(HotkeyScope::Global, command_p(), "two")
                .is_ok()
        );
    }

    #[test]
    fn workspace_override_wins_without_silent_global_takeover() {
        let registry = HotkeyLeaseRegistry::new();
        let _global = registry
            .register(HotkeyScope::Global, command_p(), "global")
            .expect("lease");
        let _workspace = registry
            .register(HotkeyScope::workspace("alpha"), command_p(), "workspace")
            .expect("lease");
        assert_eq!(
            registry
                .resolve(Some("alpha"), &command_p())
                .map(|owner| owner.owner),
            Some("workspace".into())
        );
        assert_eq!(
            registry
                .resolve(Some("beta"), &command_p())
                .map(|owner| owner.owner),
            Some("global".into())
        );
    }

    #[test]
    fn mock_backend_checks_permission_and_dispatches() {
        let mut backend = MockOsBackend::new();
        let hotkey = command_p();
        backend.register(&hotkey).expect("register");
        backend.emit(HotkeyEvent {
            hotkey: hotkey.clone(),
            timestamp_ms: 3,
        });
        assert_eq!(
            backend
                .next_event()
                .expect("event")
                .map(|event| event.timestamp_ms),
            Some(3)
        );
        backend.set_accessibility_permission(false);
        assert_eq!(backend.preflight(), Err(HotkeyError::PermissionDenied));
    }

    #[test]
    fn parse_normalizes_aliases_and_rejects_malformed_unmodified_keys() {
        assert_eq!(
            Hotkey::parse("command+option+P")
                .expect("parse")
                .to_string(),
            "cmd+opt+P"
        );
        assert_eq!(
            Hotkey::parse("meta+control+F1").expect("parse").to_string(),
            "cmd+ctrl+F1"
        );
        for value in ["cmd+", "+cmd", "cmd++p", "P", "F25"] {
            assert_eq!(Hotkey::parse(value), Err(HotkeyError::InvalidHotkey));
        }
        assert_eq!(
            Hotkey::parse("F24").expect("function key").to_string(),
            "F24"
        );
    }
}
