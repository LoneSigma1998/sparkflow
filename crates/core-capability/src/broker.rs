use crate::{
    AuthorizationDecision, AuthorizationRequest, Capability, ConfirmationReason, DenialReason,
    EffectClass, Entitlement, Grant, GrantKind, Policy, ResourceScope, ScopeError, Signature,
    TrustBinding,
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
}

#[derive(Clone, Debug)]
pub struct CapabilityBroker {
    signature: Signature,
    capabilities: HashMap<String, Capability>,
    entitlements: HashMap<String, Entitlement>,
    policy: Policy,
    grants: HashMap<String, Grant>,
    session_scopes: HashMap<String, ResourceScope>,
    allow_once_bindings: HashMap<String, (Capability, ResourceScope)>,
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
            session_scopes: HashMap::new(),
            allow_once_bindings: HashMap::new(),
            kill_switch: false,
        }
    }

    /// The four authority domains remain independently inspectable.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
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

    /// Checks licensing independently from capability authorization. Callers
    /// must pass this gate before constructing an authorization request.
    pub fn has_entitlement(&self, product: &str, now: u64) -> bool {
        self.entitlements.get(product).is_some_and(|entitlement| {
            entitlement
                .expires_at
                .is_none_or(|expires_at| now < expires_at)
        })
    }

    pub fn set_kill_switch(&mut self, enabled: bool) {
        self.kill_switch = enabled;
    }

    pub fn kill_switch_active(&self) -> bool {
        self.kill_switch
    }

    pub fn grant_allow_once(&mut self, id: impl Into<String>) -> Result<(), BrokerError> {
        self.insert_grant(Grant {
            id: id.into(),
            kind: GrantKind::AllowOnce,
        })
    }

    /// Binds a one-time grant to one exact capability and resource scope.
    pub fn grant_allow_once_for(
        &mut self,
        id: impl Into<String>,
        capability: Capability,
        scope: ResourceScope,
    ) -> Result<(), BrokerError> {
        ResourceScope::exact(scope.resources.clone()).map_err(BrokerError::InvalidScope)?;
        let id = id.into();
        self.insert_grant(Grant {
            id: id.clone(),
            kind: GrantKind::AllowOnce,
        })?;
        self.allow_once_bindings.insert(id, (capability, scope));
        Ok(())
    }

    pub fn grant_session_ttl(
        &mut self,
        _id: impl Into<String>,
        _expires_at: u64,
        _now: u64,
    ) -> Result<(), BrokerError> {
        Err(BrokerError::InvalidScope(ScopeError::Empty))
    }

    /// Grants a TTL only for exact resource identifiers.
    pub fn grant_session_ttl_scoped(
        &mut self,
        id: impl Into<String>,
        expires_at: u64,
        now: u64,
        scope: ResourceScope,
    ) -> Result<(), BrokerError> {
        if expires_at <= now {
            return Err(BrokerError::InvalidTtl);
        }
        ResourceScope::exact(scope.resources.clone()).map_err(BrokerError::InvalidScope)?;
        let id = id.into();
        self.insert_grant(Grant {
            id: id.clone(),
            kind: GrantKind::SessionTtl { expires_at },
        })?;
        self.session_scopes.insert(id, scope);
        Ok(())
    }

    pub fn grant_scoped_trust(
        &mut self,
        id: impl Into<String>,
        binding: TrustBinding,
    ) -> Result<(), BrokerError> {
        ResourceScope::exact(binding.scope.resources.clone()).map_err(BrokerError::InvalidScope)?;
        let digest = binding.digest();
        self.insert_grant(Grant {
            id: id.into(),
            kind: GrantKind::ScopedTrust {
                binding,
                binding_digest: digest,
            },
        })
    }

    pub fn revoke_grant(&mut self, id: &str) -> Result<(), BrokerError> {
        if self.grants.remove(id).is_none() {
            return Err(BrokerError::UnknownGrant);
        }
        self.session_scopes.remove(id);
        self.allow_once_bindings.remove(id);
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
        if request.sensitive
            || self
                .policy
                .sensitive_capabilities
                .iter()
                .any(|name| name == &request.capability.name)
        {
            return AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::SensitiveData,
            };
        }
        if let Some(reason) = confirmation_reason(request) {
            return AuthorizationDecision::RequiresConfirmation { reason };
        }
        if !self.policy_allows(request) {
            return AuthorizationDecision::Denied(DenialReason::PolicyDenied);
        }
        if self
            .capabilities
            .get(&request.capability.name)
            .is_none_or(|capability| capability != &request.capability)
        {
            return AuthorizationDecision::Denied(DenialReason::CapabilityNotRegistered);
        }
        let Some(grant) = self.grants.get(grant_id).cloned() else {
            return AuthorizationDecision::Denied(DenialReason::MissingGrant);
        };
        match grant.kind {
            GrantKind::AllowOnce => {
                if let Some((capability, scope)) = self.allow_once_bindings.get(grant_id)
                    && (capability != &request.capability || !scope.contains(&request.resource))
                {
                    return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
                }
                self.grants.remove(grant_id);
                self.allow_once_bindings.remove(grant_id);
                AuthorizationDecision::Allowed
            }
            GrantKind::SessionTtl { expires_at } => {
                if now >= expires_at {
                    self.grants.remove(grant_id);
                    self.session_scopes.remove(grant_id);
                    AuthorizationDecision::Denied(DenialReason::ExpiredGrant)
                } else if self
                    .session_scopes
                    .get(grant_id)
                    .is_none_or(|scope| !scope.contains(&request.resource))
                {
                    AuthorizationDecision::Denied(DenialReason::ResourceNotGranted)
                } else {
                    AuthorizationDecision::Allowed
                }
            }
            GrantKind::ScopedTrust {
                binding,
                binding_digest,
            } => {
                if binding.digest() != binding_digest {
                    return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
                }
                if !binding_matches(&binding, request) {
                    return AuthorizationDecision::Denied(DenialReason::BindingMismatch);
                }
                if !binding.scope.contains(&request.resource) {
                    return AuthorizationDecision::Denied(DenialReason::ResourceNotGranted);
                }
                AuthorizationDecision::Allowed
            }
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

    fn insert_grant(&mut self, grant: Grant) -> Result<(), BrokerError> {
        if self.grants.contains_key(&grant.id) {
            return Err(BrokerError::DuplicateGrant);
        }
        self.grants.insert(grant.id.clone(), grant);
        Ok(())
    }

    fn policy_allows(&self, request: &AuthorizationRequest) -> bool {
        if self.policy.version != request.policy_version || self.signature.signer != request.signer
        {
            return false;
        }
        match request.effect {
            EffectClass::Pure => self.policy.allow_pure,
            EffectClass::Reversible => self.policy.allow_reversible,
            EffectClass::Compensable | EffectClass::Irreversible => false,
        }
    }
}

fn confirmation_reason(request: &AuthorizationRequest) -> Option<ConfirmationReason> {
    if request.sensitive {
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

fn binding_matches(binding: &TrustBinding, request: &AuthorizationRequest) -> bool {
    binding.workflow_hash == request.workflow_hash
        && binding.dependency_lock_hash == request.dependency_lock_hash
        && binding.signer == request.signer
        && binding.capability == request.capability
        && binding.policy_version == request.policy_version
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
    fn allow_once_is_consumed() {
        let mut broker = broker();
        broker.grant_allow_once("g").expect("grant");
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Pure), 0),
            AuthorizationDecision::Allowed
        );
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Pure), 0),
            AuthorizationDecision::Denied(DenialReason::MissingGrant)
        );
    }

    #[test]
    fn ttl_expires_and_wildcards_are_rejected() {
        let mut broker = broker();
        assert_eq!(
            broker.grant_session_ttl("g", 10, 0),
            Err(BrokerError::InvalidScope(ScopeError::Empty))
        );
        assert_eq!(ResourceScope::exact(["*"]), Err(ScopeError::Wildcard));
    }

    #[test]
    fn scoped_ttl_cannot_be_expanded_to_another_resource() {
        let mut broker = broker();
        broker
            .grant_session_ttl_scoped("g", 10, 0, ResourceScope::exact(["/tmp/a"]).expect("scope"))
            .expect("grant");
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Pure), 1),
            AuthorizationDecision::Allowed
        );
        let mut expanded = request(EffectClass::Pure);
        expanded.resource = "/tmp/other".into();
        assert_eq!(
            broker.authorize("g", &expanded, 1),
            AuthorizationDecision::Denied(DenialReason::ResourceNotGranted)
        );
    }

    #[test]
    fn bound_allow_once_rejects_capability_or_resource_expansion() {
        let mut broker = broker();
        let capability = request(EffectClass::Pure).capability;
        broker
            .grant_allow_once_for(
                "g",
                capability,
                ResourceScope::exact(["/tmp/a"]).expect("scope"),
            )
            .expect("grant");
        let mut expanded = request(EffectClass::Pure);
        expanded.resource = "/tmp/other".into();
        assert_eq!(
            broker.authorize("g", &expanded, 0),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
    }

    #[test]
    fn policy_sensitive_capability_forces_confirmation() {
        let mut broker = broker();
        broker.register_capability(Capability {
            name: "network.write".into(),
            parameters: json!({}),
        });
        broker.grant_allow_once("g").expect("grant");
        let mut request = request(EffectClass::Pure);
        request.capability = Capability {
            name: "network.write".into(),
            parameters: json!({}),
        };
        assert_eq!(
            broker.authorize("g", &request, 0),
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::SensitiveData
            }
        );
    }

    #[test]
    fn entitlement_is_independent_and_revocable() {
        let mut broker = broker();
        broker.register_entitlement(Entitlement {
            product: "workflow-pro".into(),
            license_id: "lic-1".into(),
            expires_at: Some(10),
        });
        assert!(broker.has_entitlement("workflow-pro", 9));
        assert!(!broker.has_entitlement("workflow-pro", 10));
        broker.revoke_entitlement("workflow-pro");
        assert!(!broker.has_entitlement("workflow-pro", 0));
    }

    #[test]
    fn entitlement_gate_denies_when_license_is_missing() {
        let mut broker = broker();
        broker.grant_allow_once("g").expect("grant");
        assert_eq!(
            broker.authorize_with_entitlement("workflow-pro", "g", &request(EffectClass::Pure), 0),
            AuthorizationDecision::Denied(DenialReason::MissingEntitlement)
        );
    }

    #[test]
    fn irreversible_requires_confirmation_before_any_grant() {
        let mut broker = broker();
        broker.grant_allow_once("g").expect("grant");
        let decision = broker.authorize("g", &request(EffectClass::Irreversible), 0);
        assert_eq!(
            decision,
            AuthorizationDecision::RequiresConfirmation {
                reason: ConfirmationReason::IrreversibleEffect
            }
        );
    }

    #[test]
    fn scoped_trust_invalidates_on_workflow_hash_change() {
        let mut broker = broker();
        let binding = TrustBinding {
            workflow_hash: "wf".into(),
            dependency_lock_hash: "deps".into(),
            signer: "alice".into(),
            capability: request(EffectClass::Pure).capability,
            scope: ResourceScope::exact(["/tmp/a"]).expect("scope"),
            policy_version: "p1".into(),
        };
        broker.grant_scoped_trust("g", binding).expect("grant");
        let mut changed = request(EffectClass::Pure);
        changed.workflow_hash = "tampered".into();
        assert_eq!(
            broker.authorize("g", &changed, 0),
            AuthorizationDecision::Denied(DenialReason::BindingMismatch)
        );
    }

    #[test]
    fn kill_switch_denies_everything() {
        let mut broker = broker();
        broker.grant_allow_once("g").expect("grant");
        broker.set_kill_switch(true);
        assert_eq!(
            broker.authorize("g", &request(EffectClass::Pure), 0),
            AuthorizationDecision::Denied(DenialReason::KillSwitch)
        );
    }
}
