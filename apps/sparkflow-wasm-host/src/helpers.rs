use super::{CapabilityAuthorization, CoreEffectClass};
use sparkflow_core_capability::{CapabilityBroker, Policy, Signature};
use std::time::{SystemTime, UNIX_EPOCH};

impl Default for CapabilityAuthorization {
    fn default() -> Self {
        Self {
            grant_id: None,
            effect: CoreEffectClass::Pure,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
        }
    }
}

pub(super) fn default_broker() -> CapabilityBroker {
    CapabilityBroker::new(
        Signature {
            signer: "sparkflow-host".to_owned(),
            algorithm: "internal".to_owned(),
            value: String::new(),
        },
        Policy {
            version: "1".to_owned(),
            allow_pure: true,
            allow_reversible: true,
            sensitive_capabilities: Vec::new(),
        },
    )
}

pub(super) fn new_session_id() -> Vec<u8> {
    static NEXT_SESSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let sequence = NEXT_SESSION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let now = unix_now_ms();
    [now.to_be_bytes(), sequence.to_be_bytes()].concat()
}

pub(super) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(u64::MAX)
        })
}
