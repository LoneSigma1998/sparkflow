use crate::{
    AuthorizationDecision, AuthorizationRequest, Capability, ConfirmationReason, DenialReason,
    EffectClass, Entitlement, Grant, GrantBinding, GrantKind, Policy, ResourceScope, ScopeError,
    Signature, TrustBinding,
};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("invalid resource scope: {0:?}")]
    InvalidScope(ScopeError),
    #[error("grant id already exists")]
    DuplicateGrant,
    #[error("unknown grant")]
    UnknownGrant,
    #[error("scoped trust binding digest does not match")]
    BindingTampered,
    #[error("session TTL must be in the future")]
    InvalidTtl,
    #[error("grant must include a workflow, capability, and exact resource binding")]
    MissingBinding,
    #[error("kill switch is active")]
    KillSwitchActive,
}

#[derive(Clone, Debug)]
pub struct CapabilityBroker {
    signature: Signature,
    capabilities: HashMap<String, Capability>,
    entitlements: HashMap<String, Entitlement>,
    policy: Policy,
    grants: HashMap<String, Grant>,
    grant_bindings: HashMap<String, GrantBinding>,
    kill_switch: bool,
}

impl CapabilityBroker {
    pub fn new(signature: Signature, policy: Policy) -> Self {
        Self {
            signature,
            capabilities: HashMap::new(),
            entitlements: HashMap::new(),
            policy,
            grants: HashMap::new(),
            grant_bindings: HashMap::new(),
            kill_switch: false,
        }
    }

    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Returns a deterministic snapshot of active grants paired with their bindings.
    pub fn list_grants(&self) -> Vec<(Grant, GrantBinding)> {
        let mut items = self
            .grants
            .iter()
            .filter_map(|(id, grant)| {
                self.grant_bindings
                    .get(id)
                    .map(|binding| (grant.clone(), binding.clone()))
            })
            .collect::<Vec<_>>();
        items.sort_by(|left, right| left.0.id.cmp(&right.0.id));
        items
    }

    pub fn register_capability(&mut self, capability: Capability) {
        self.capabilities
            .insert(capability.name.clone(), capability);
    }

    pub fn register_entitlement(&mut self, entitlement: Entitlement) {
        self.entitlements
            .insert(entitlement.product.clone(), entitlement);
    }

    pub fn revoke_entitlement(&mut self, product: &str) {
        self.entitlements.remove(product);
    }

    pub fn has_entitlement(&self, product: &str, now: u64) -> bool {
        self.entitlements.get(product).is_some_and(|entitlement| {
            entitlement
                .expires_at
                .is_none_or(|expires_at| now < expires_at)
        })
    }

    /// Enabling the switch is destructive by design. Releasing it never revives
    /// a grant that existed before the emergency stop.
    pub fn set_kill_switch(&mut self, enabled: bool) {
        if enabled {
            self.grants.clear();
            self.grant_bindings.clear();
        }
        self.kill_switch = enabled;
    }

    pub fn kill_switch_active(&self) -> bool {
        self.kill_switch
    }

    /// The old unbound API remains as a compile-time migration aid but cannot
    /// create an executable grant.
    pub fn grant_allow_once(&mut self, _id: impl Into<String>) -> Result<(), BrokerError> {
        Err(BrokerError::MissingBinding)
    }

    pub fn grant_allow_once_bound(
        &mut self,
        id: impl Into<String>,
        binding: GrantBinding,
    ) -> Result<(), BrokerError> {
        binding.validate().map_err(BrokerError::InvalidScope)?;
        let id = id.into();
        self.insert_grant(id.clone(), GrantKind::AllowOnce)?;
        self.grant_bindings.insert(id, binding.normalized());
        Ok(())
    }

    /// Convenience API for a request already carrying the complete trust tuple.
    pub fn grant_allow_once_for(
        &mut self,
        id: impl Into<String>,
        request: &AuthorizationRequest,
    ) -> Result<(), BrokerError> {
        let binding = request.grant_binding().map_err(BrokerError::InvalidScope)?;
        self.grant_allow_once_bound(id, binding)
    }

    pub fn grant_session_ttl(
        &mut self,
        _id: impl Into<String>,
        _expires_at: u64,
        _now: u64,
    ) -> Result<(), BrokerError> {
        Err(BrokerError::MissingBinding)
    }

    pub fn grant_session_ttl_scoped(
        &mut self,
        _id: impl Into<String>,
        _expires_at: u64,
        _now: u64,
        _scope: ResourceScope,
    ) -> Result<(), BrokerError> {
        Err(BrokerError::MissingBinding)
    }

    pub fn grant_session_ttl_bound(
        &mut self,
        id: impl Into<String>,
        expires_at: u64,
        now: u64,
        binding: GrantBinding,
    ) -> Result<(), BrokerError> {
        if expires_at <= now {
            return Err(BrokerError::InvalidTtl);
        }
        binding.validate().map_err(BrokerError::InvalidScope)?;
        let id = id.into();
        self.insert_grant(id.clone(), GrantKind::SessionTtl { expires_at })?;
        self.grant_bindings.insert(id, binding.normalized());
        Ok(())
    }

    pub fn grant_scoped_trust(
        &mut self,
        id: impl Into<String>,
        binding: TrustBinding,
    ) -> Result<(), BrokerError> {
        let grant_binding = binding.grant_binding().map_err(BrokerError::InvalidScope)?;
        let digest = binding.digest();
        let id = id.into();
        self.insert_grant(
            id.clone(),
            GrantKind::ScopedTrust {
                binding,
                binding_digest: digest,
            },
        )?;
        self.grant_bindings.insert(id, grant_binding);
        Ok(())
    }

    pub fn revoke_grant(&mut self, id: &str) -> Result<(), BrokerError> {
        if self.grants.remove(id).is_none() {
            return Err(BrokerError::UnknownGrant);
        }
        self.grant_bindings.remove(id);
        Ok(())
    }

    pub fn authorize(
        &mut self,
        grant_id: &str,
        request: &AuthorizationRequest,
        now: u64,
    ) -> AuthorizationDecision {
        if self.kill_switch {
            return AuthorizationDecision::Denied(DenialReason::KillSwitch);
        }
        if request.grant_binding().is_err() {
            return AuthorizationDecision::Denied(DenialReason::InvalidScope);
        }
        if !self.identity_allows(request) {
            return AuthorizationDecision::Denied(DenialReason::PolicyDenied);
        }

        let confirmation = self.confirmation_reason(request);
        let grant = self.grants.get(grant_id).cloned();
        if let Some(reason) = confirmation {
            let Some(grant) = grant else {
                return AuthorizationDecision::RequiresConfirmation { reason };
            };
            if !self.binding_matches(grant_id, request) {
                return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
            }
            return self.consume_confirmed_grant(grant_id, grant, request, now);
        }

        if let Some(grant) = grant {
            if !self.binding_matches(grant_id, request) {
                return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
            }
            return self.consume_confirmed_grant(grant_id, grant, request, now);
        }

        if self.static_policy_allows(request) {
            AuthorizationDecision::Allowed
        } else {
            AuthorizationDecision::Denied(DenialReason::PolicyDenied)
        }
    }

    pub fn authorize_with_entitlement(
        &mut self,
        product: &str,
        grant_id: &str,
        request: &AuthorizationRequest,
        now: u64,
    ) -> AuthorizationDecision {
        if !self.has_entitlement(product, now) {
            return AuthorizationDecision::Denied(DenialReason::MissingEntitlement);
        }
        self.authorize(grant_id, request, now)
    }

    fn insert_grant(&mut self, id: String, kind: GrantKind) -> Result<(), BrokerError> {
        if self.kill_switch {
            return Err(BrokerError::KillSwitchActive);
        }
        if self.grants.contains_key(&id) {
            return Err(BrokerError::DuplicateGrant);
        }
        self.grants.insert(id.clone(), Grant { id, kind });
        Ok(())
    }

    fn identity_allows(&self, request: &AuthorizationRequest) -> bool {
        self.policy.version == request.policy_version
            && self.signature.signer == request.signer
            && self
                .capabilities
                .get(&request.capability.name)
                .is_some_and(|capability| capability.matches(&request.capability))
    }

    fn static_policy_allows(&self, request: &AuthorizationRequest) -> bool {
        match request.effect {
            EffectClass::Pure => self.policy.allow_pure,
            EffectClass::Reversible => {
                self.policy.allow_reversible
                    && !request.sensitive
                    && !request.batch
                    && !request.cross_boundary_write
            }
            EffectClass::Compensable | EffectClass::Irreversible => false,
        }
    }

    fn confirmation_reason(&self, request: &AuthorizationRequest) -> Option<ConfirmationReason> {
        if request.sensitive
            || self
                .policy
                .sensitive_capabilities
                .iter()
                .any(|name| name == &request.capability.name)
        {
            return Some(ConfirmationReason::SensitiveData);
        }
        if request.batch {
            return Some(ConfirmationReason::BatchOperation);
        }
        if request.cross_boundary_write {
            return Some(ConfirmationReason::CrossBoundaryWrite);
        }
        match request.effect {
            EffectClass::Compensable => Some(ConfirmationReason::CompensableEffect),
            EffectClass::Irreversible => Some(ConfirmationReason::IrreversibleEffect),
            EffectClass::Pure | EffectClass::Reversible => None,
        }
    }

    fn binding_matches(&self, grant_id: &str, request: &AuthorizationRequest) -> bool {
        self.grant_bindings
            .get(grant_id)
            .is_some_and(|binding| binding.matches(request))
    }

    fn consume_confirmed_grant(
        &mut self,
        grant_id: &str,
        grant: Grant,
        request: &AuthorizationRequest,
        now: u64,
    ) -> AuthorizationDecision {
        match grant.kind {
            GrantKind::AllowOnce => {
                self.grants.remove(grant_id);
                self.grant_bindings.remove(grant_id);
                AuthorizationDecision::Allowed
            }
            GrantKind::SessionTtl { expires_at } => {
                if now >= expires_at {
                    self.grants.remove(grant_id);
                    self.grant_bindings.remove(grant_id);
                    AuthorizationDecision::Denied(DenialReason::ExpiredGrant)
                } else {
                    AuthorizationDecision::Allowed
                }
            }
            GrantKind::ScopedTrust {
                binding,
                binding_digest,
            } => {
                let Ok(grant_binding) = binding.grant_binding() else {
                    return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
                };
                if binding.digest() != binding_digest
                    || binding.dependency_lock_hash != request.dependency_lock_hash
                    || !grant_binding.matches(request)
                {
                    return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
                }
                AuthorizationDecision::Allowed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn broker() -> CapabilityBroker {
        let mut broker = CapabilityBroker::new(
            Signature {
                signer: "alice".into(),
                algorithm: "ed25519".into(),
                value: "sig".into(),
            },
            Policy {
                version: "p1".into(),
                allow_pure: true,
                allow_reversible: true,
                sensitive_capabilities: vec!["network.write".into()],
            },
        );
        broker.register_capability(Capability {
            name: "file.read".into(),
            parameters: json!({"mode": "ro"}),
        });
        broker
    }

    fn request(effect: EffectClass) -> AuthorizationRequest {
        AuthorizationRequest {
            capability: Capability {
                name: "file.read".into(),
                parameters: json!({"mode": "ro"}),
            },
            resource: "/tmp/a".into(),
            effect,
            sensitive: false,
            batch: false,
            cross_boundary_write: false,
            workflow_hash: "wf".into(),
            dependency_lock_hash: "deps".into(),
            signer: "alice".into(),
            policy_version: "p1".into(),
        }
    }

    #[test]
    fn unbound_grants_are_rejected() {
        let mut broker = broker();
        assert_eq!(
            broker.grant_allow_once("g"),
            Err(BrokerError::MissingBinding)
        );
        assert_eq!(
            broker.grant_session_ttl("g", 10, 0),
            Err(BrokerError::MissingBinding)
        );
    }

    #[test]
    fn static_low_risk_requests_do_not_need_a_grant() {
        let mut broker = broker();
        assert_eq!(
            broker.authorize("", &request(EffectClass::Pure), 0),
            AuthorizationDecision::Allowed
        );
        assert_eq!(
            broker.authorize("", &request(EffectClass::Reversible), 0),
            AuthorizationDecision::Allowed
        );
    }

    #[test]
    fn pending_irreversible_request_is_released_by_bound_allow_once() {
        let mut broker = broker();
        let mut pending = request(EffectClass::Irreversible);
        pending.cross_boundary_write = true;
        broker
            .grant_allow_once_for("g", &pending)
            .expect("bound grant");
        assert_eq!(
            broker.authorize("g", &pending, 0),
            AuthorizationDecision::Allowed
        );
        assert_eq!(
            broker.authorize("g", &pending, 0),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::CrossBoundaryWrite
            }
        );
    }

    #[test]
    fn session_ttl_cannot_cross_capability_or_workflow() {
        let mut broker = broker();
        let binding = request(EffectClass::Pure).grant_binding().expect("binding");
        broker
            .grant_session_ttl_bound("g", 10, 0, binding)
            .expect("grant");
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Pure), 1),
            AuthorizationDecision::Allowed
        );
        let mut changed = request(EffectClass::Pure);
        changed.capability.name = "file.write".into();
        assert_eq!(
            broker.authorize("g", &changed, 1),
            AuthorizationDecision::Denied(DenialReason::PolicyDenied)
        );
        let mut changed = request(EffectClass::Pure);
        changed.workflow_hash = "other".into();
        assert_eq!(
            broker.authorize("g", &changed, 1),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
    }

    #[test]
    fn kill_switch_clears_grants_and_does_not_revive_them() {
        let mut broker = broker();
        broker
            .grant_allow_once_for("g", &request(EffectClass::Pure))
            .expect("grant");
        broker.set_kill_switch(true);
        assert_eq!(
            broker.grant_allow_once_for("new", &request(EffectClass::Pure)),
            Err(BrokerError::KillSwitchActive)
        );
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Pure), 0),
            AuthorizationDecision::Denied(DenialReason::KillSwitch)
        );
        broker.set_kill_switch(false);
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Irreversible), 0),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::IrreversibleEffect
            }
        );
    }

    #[test]
    fn path_scope_rejects_traversal_and_drive_prefixes() {
        for bad in [
            "/tmp/../x",
            "/tmp/./x",
            "/tmp//x",
            "/tmp/a\0b",
            "C:../x",
            "https://api.example.test/../secret",
        ] {
            assert!(ResourceScope::exact([bad]).is_err(), "accepted {bad:?}");
        }
        assert!(ResourceScope::exact(["/tmp/a"]).is_ok());
        assert!(ResourceScope::exact(["https://api.example.test/v1"]).is_ok());
        assert!(ResourceScope::exact(["mcp://gateway.example.test/tools"]).is_ok());
    }

    #[test]
    fn scoped_trust_rejects_dependency_lock_tampering() {
        let mut broker = broker();
        let request = request(EffectClass::Irreversible);
        let binding = TrustBinding {
            workflow_hash: request.workflow_hash.clone(),
            dependency_lock_hash: "deps-SAFE-111".into(),
            signer: request.signer.clone(),
            capability: request.capability.clone(),
            scope: ResourceScope::exact([request.resource.clone()]).expect("scope"),
            policy_version: request.policy_version.clone(),
        };
        broker
            .grant_scoped_trust("trust", binding)
            .expect("trust grant");

        assert_eq!(
            broker.authorize("trust", &request, 0),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );

        let mut safe = request;
        safe.dependency_lock_hash = "deps-SAFE-111".into();
        assert_eq!(
            broker.authorize("trust", &safe, 0),
            AuthorizationDecision::Allowed
        );

        let mut trojan = safe;
        trojan.dependency_lock_hash = "deps-TROJAN-999".into();
        assert_eq!(
            broker.authorize("trust", &trojan, 0),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
    }

    #[test]
    fn dependency_lock_hash_change_invalidates_allow_once_session_and_scoped_grants() {
        let mut broker = broker();
        let req_v1 = request(EffectClass::Irreversible);
        let mut req_v2 = req_v1.clone();
        req_v2.dependency_lock_hash = "deps-v2".into();

        // AllowOnce
        broker
            .grant_allow_once_for("once", &req_v1)
            .expect("allow_once grant");
        assert_eq!(
            broker.authorize("once", &req_v2, 0),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
        assert_eq!(
            broker.authorize("", &req_v2, 0),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::IrreversibleEffect
            }
        );

        // SessionTtl
        let session_binding = req_v1.grant_binding().expect("session binding");
        assert_eq!(
            session_binding.dependency_lock_hash,
            req_v1.dependency_lock_hash
        );
        broker
            .grant_session_ttl_bound("session", 100, 0, session_binding)
            .expect("session grant");
        assert_eq!(
            broker.authorize("session", &req_v1, 10),
            AuthorizationDecision::Allowed
        );
        assert_eq!(
            broker.authorize("session", &req_v2, 11),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
        assert_eq!(
            broker.authorize("", &req_v2, 11),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::IrreversibleEffect
            }
        );

        // ScopedTrust
        let trust = TrustBinding {
            workflow_hash: req_v1.workflow_hash.clone(),
            dependency_lock_hash: req_v1.dependency_lock_hash.clone(),
            signer: req_v1.signer.clone(),
            capability: req_v1.capability.clone(),
            scope: ResourceScope::exact([req_v1.resource.clone()]).expect("scope"),
            policy_version: req_v1.policy_version.clone(),
        };
        assert_eq!(
            trust
                .grant_binding()
                .expect("trust grant binding")
                .dependency_lock_hash,
            req_v1.dependency_lock_hash
        );
        broker
            .grant_scoped_trust("scoped", trust)
            .expect("scoped grant");
        assert_eq!(
            broker.authorize("scoped", &req_v1, 12),
            AuthorizationDecision::Allowed
        );
        assert_eq!(
            broker.authorize("scoped", &req_v2, 13),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
        assert_eq!(
            broker.authorize("", &req_v2, 13),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::IrreversibleEffect
            }
        );
    }

    #[test]
    fn empty_or_whitespace_binding_fields_fail_closed() {
        let mut broker = broker();
        let base = request(EffectClass::Pure);
        let invalid_cases: Vec<(&str, AuthorizationRequest)> = vec![
            ("empty workflow_hash", {
                let mut r = base.clone();
                r.workflow_hash = String::new();
                r
            }),
            ("whitespace workflow_hash", {
                let mut r = base.clone();
                r.workflow_hash = "   \t ".into();
                r
            }),
            ("empty dependency_lock_hash", {
                let mut r = base.clone();
                r.dependency_lock_hash = String::new();
                r
            }),
            ("whitespace dependency_lock_hash", {
                let mut r = base.clone();
                r.dependency_lock_hash = " \n ".into();
                r
            }),
            ("empty signer", {
                let mut r = base.clone();
                r.signer = String::new();
                r
            }),
            ("whitespace signer", {
                let mut r = base.clone();
                r.signer = "   ".into();
                r
            }),
            ("empty policy_version", {
                let mut r = base.clone();
                r.policy_version = String::new();
                r
            }),
            ("whitespace policy_version", {
                let mut r = base.clone();
                r.policy_version = "\t".into();
                r
            }),
        ];

        for (label, invalid_req) in invalid_cases {
            assert_eq!(
                invalid_req.grant_binding(),
                Err(ScopeError::Empty),
                "{label}: AuthorizationRequest::grant_binding must fail closed"
            );
            assert_eq!(
                broker.grant_allow_once_for("once", &invalid_req),
                Err(BrokerError::InvalidScope(ScopeError::Empty)),
                "{label}: grant_allow_once_for must fail closed"
            );
            let manual_binding = GrantBinding {
                workflow_hash: invalid_req.workflow_hash.clone(),
                dependency_lock_hash: invalid_req.dependency_lock_hash.clone(),
                capability: invalid_req.capability.clone(),
                scope: ResourceScope::exact([invalid_req.resource.clone()]).expect("scope"),
                signer: invalid_req.signer.clone(),
                policy_version: invalid_req.policy_version.clone(),
            };
            assert_eq!(
                broker.grant_allow_once_bound("once", manual_binding.clone()),
                Err(BrokerError::InvalidScope(ScopeError::Empty)),
                "{label}: grant_allow_once_bound must fail closed"
            );
            assert_eq!(
                broker.grant_session_ttl_bound("session", 10, 0, manual_binding),
                Err(BrokerError::InvalidScope(ScopeError::Empty)),
                "{label}: grant_session_ttl_bound must fail closed"
            );
            let trust = TrustBinding {
                workflow_hash: invalid_req.workflow_hash.clone(),
                dependency_lock_hash: invalid_req.dependency_lock_hash.clone(),
                signer: invalid_req.signer.clone(),
                capability: invalid_req.capability.clone(),
                scope: ResourceScope::exact([invalid_req.resource.clone()]).expect("scope"),
                policy_version: invalid_req.policy_version.clone(),
            };
            assert_eq!(
                trust.grant_binding(),
                Err(ScopeError::Empty),
                "{label}: TrustBinding::grant_binding must fail closed"
            );
            assert_eq!(
                broker.grant_scoped_trust("scoped", trust),
                Err(BrokerError::InvalidScope(ScopeError::Empty)),
                "{label}: grant_scoped_trust must fail closed"
            );
            assert_eq!(
                broker.authorize("", &invalid_req, 0),
                AuthorizationDecision::Denied(DenialReason::InvalidScope),
                "{label}: authorize must fail closed even for Pure effect"
            );
        }
    }

    #[test]
    fn capability_parameter_or_policy_version_change_invalidates_grants() {
        let mut broker = broker();
        let req_v1 = request(EffectClass::Irreversible);
        let binding_v1 = req_v1.grant_binding().expect("binding");
        let trust_v1 = TrustBinding {
            workflow_hash: req_v1.workflow_hash.clone(),
            dependency_lock_hash: req_v1.dependency_lock_hash.clone(),
            signer: req_v1.signer.clone(),
            capability: req_v1.capability.clone(),
            scope: ResourceScope::exact([req_v1.resource.clone()]).expect("scope"),
            policy_version: req_v1.policy_version.clone(),
        };

        broker
            .grant_allow_once_bound("once", binding_v1.clone())
            .expect("once");
        broker
            .grant_session_ttl_bound("session", 100, 0, binding_v1.clone())
            .expect("session");
        broker
            .grant_scoped_trust("scoped", trust_v1)
            .expect("scoped");

        // Parameter change while broker still expects old parameters -> PolicyDenied.
        let mut changed_params = req_v1.clone();
        changed_params.capability.parameters = json!({"mode": "rw"});
        assert!(!binding_v1.matches(&changed_params));
        for grant_id in ["once", "session", "scoped"] {
            assert_eq!(
                broker.authorize(grant_id, &changed_params, 1),
                AuthorizationDecision::Denied(DenialReason::PolicyDenied)
            );
        }

        // Parameter change even after broker registers the new parameters -> BindingMismatch.
        broker.register_capability(changed_params.capability.clone());
        for grant_id in ["once", "session", "scoped"] {
            assert_eq!(
                broker.authorize(grant_id, &changed_params, 2),
                AuthorizationDecision::Denied(DenialReason::BindingMismatch)
            );
        }
        assert_eq!(
            broker.authorize("", &changed_params, 2),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::IrreversibleEffect
            }
        );

        // Policy version change on request -> PolicyDenied & GrantBinding::matches is false.
        let mut changed_policy = req_v1.clone();
        changed_policy.policy_version = "p2".into();
        assert!(!binding_v1.matches(&changed_policy));
        broker.register_capability(req_v1.capability.clone());
        for grant_id in ["once", "session", "scoped"] {
            assert_eq!(
                broker.authorize(grant_id, &changed_policy, 3),
                AuthorizationDecision::Denied(DenialReason::PolicyDenied)
            );
        }

        // Stale grant bound to an older policy version ("p0") when broker & request use "p1"
        // -> BindingMismatch across AllowOnce, SessionTtl, and ScopedTrust.
        let mut stale_binding = binding_v1;
        stale_binding.policy_version = "p0".into();
        let stale_trust = TrustBinding {
            workflow_hash: stale_binding.workflow_hash.clone(),
            dependency_lock_hash: stale_binding.dependency_lock_hash.clone(),
            signer: stale_binding.signer.clone(),
            capability: stale_binding.capability.clone(),
            scope: stale_binding.scope.clone(),
            policy_version: "p0".into(),
        };
        broker
            .grant_allow_once_bound("stale-once", stale_binding.clone())
            .expect("stale-once");
        broker
            .grant_session_ttl_bound("stale-session", 100, 0, stale_binding)
            .expect("stale-session");
        broker
            .grant_scoped_trust("stale-scoped", stale_trust)
            .expect("stale-scoped");
        for grant_id in ["stale-once", "stale-session", "stale-scoped"] {
            assert_eq!(
                broker.authorize(grant_id, &req_v1, 4),
                AuthorizationDecision::Denied(DenialReason::BindingMismatch)
            );
        }
    }

    #[test]
    fn canonical_parameter_normalization_matches_equivalent_objects_and_rejects_changes() {
        let mut broker = broker();
        let cap_a = Capability {
            name: "http.post".into(),
            parameters: json!({"b": 2, "a": {"y": true, "x": 1}}),
        };
        let cap_b = Capability {
            name: "http.post".into(),
            parameters: json!({"a": {"x": 1, "y": true}, "b": 2}),
        };
        let cap_diff = Capability {
            name: "http.post".into(),
            parameters: json!({"a": {"x": 2, "y": true}, "b": 2}),
        };
        broker.register_capability(cap_a.clone());

        let mut req_a = request(EffectClass::Irreversible);
        req_a.capability = cap_a;
        let mut req_b = req_a.clone();
        req_b.capability = cap_b;
        let mut req_diff = req_a.clone();
        req_diff.capability = cap_diff;

        let binding = req_a.grant_binding().expect("binding");
        assert!(binding.matches(&req_b));
        assert!(!binding.matches(&req_diff));

        broker
            .grant_session_ttl_bound("norm", 100, 0, binding)
            .expect("grant");
        assert_eq!(
            broker.authorize("norm", &req_b, 1),
            AuthorizationDecision::Allowed
        );
        broker.register_capability(req_diff.capability.clone());
        assert_eq!(
            broker.authorize("norm", &req_diff, 2),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
    }
}
