//! Grant management and fail-closed authorization for `ScriptHostServer`.

use super::{
    AuthorizedExecutionSpec, DEFAULT_POLICY_VERSION, EndpointKind, HostError, MAX_GRANTS,
    RequestMode, ScriptHostServer, ScriptSpec, broker_for_binding,
    build_authorized_execution_spec_for_effect, build_authorized_execution_spec_with_path, now_ms,
    trust_binding_from_request, verify_core_grant_token,
};
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, CapabilityBroker, EffectClass,
    GrantApprovalSource, GrantBinding, TrustBinding,
};
use std::time::Duration;

impl ScriptHostServer {
    pub fn build_authorized_execution(
        &self,
        spec: &ScriptSpec,
    ) -> Result<AuthorizedExecutionSpec, HostError> {
        build_authorized_execution_spec_with_path(
            spec,
            self.config.timeout,
            &self.config.controlled_path,
        )
    }

    pub fn build_authorization_request(
        &self,
        spec: &ScriptSpec,
    ) -> Result<AuthorizationRequest, HostError> {
        self.build_authorized_execution(spec)
            .map(|authorized| authorized.request)
    }

    pub fn grant_scoped_trust(
        &self,
        grant_id: impl Into<String>,
        spec: &ScriptSpec,
    ) -> Result<TrustBinding, HostError> {
        Self::reject_client_trust_claims(spec)?;
        let grant_id = Self::validate_grant_id(grant_id.into())?;
        let request = self.build_authorization_request(spec)?;
        let binding = trust_binding_from_request(&request)?;
        Self::require_active_policy(&binding.policy_version)?;
        let mut broker = broker_for_binding(&binding, DEFAULT_POLICY_VERSION);
        broker
            .grant_scoped_trust(grant_id.clone(), binding.clone())
            .map_err(|error| HostError::CapabilityDenied(error.to_string()))?;
        self.insert_grant_broker(grant_id, broker)?;
        Ok(binding)
    }

    pub fn grant_session_ttl(
        &self,
        grant_id: impl Into<String>,
        spec: &ScriptSpec,
        ttl: Duration,
    ) -> Result<GrantBinding, HostError> {
        Self::reject_client_trust_claims(spec)?;
        let grant_id = Self::validate_grant_id(grant_id.into())?;
        let ttl_ms = ttl.as_millis().min(u64::MAX as u128) as u64;
        if ttl_ms == 0 {
            return Err(HostError::CapabilityDenied(
                "session grant TTL must be positive".into(),
            ));
        }
        let now = now_ms();
        let expires_at = now.saturating_add(ttl_ms);
        let request = self.build_authorization_request(spec)?;
        let trust = trust_binding_from_request(&request)?;
        Self::require_active_policy(&trust.policy_version)?;
        let binding = trust
            .grant_binding()
            .map_err(|error| HostError::CapabilityDenied(format!("{error:?}")))?;
        let mut broker = broker_for_binding(&trust, DEFAULT_POLICY_VERSION);
        broker
            .grant_session_ttl_bound(grant_id.clone(), expires_at, now, binding.clone())
            .map_err(|error| HostError::CapabilityDenied(error.to_string()))?;
        self.insert_grant_broker(grant_id, broker)?;
        Ok(binding)
    }

    pub fn grant_allow_once(
        &self,
        grant_id: impl Into<String>,
        spec: &ScriptSpec,
    ) -> Result<GrantBinding, HostError> {
        Self::reject_client_trust_claims(spec)?;
        let grant_id = Self::validate_grant_id(grant_id.into())?;
        let request = self.build_authorization_request(spec)?;
        let trust = trust_binding_from_request(&request)?;
        Self::require_active_policy(&trust.policy_version)?;
        let binding = trust
            .grant_binding()
            .map_err(|error| HostError::CapabilityDenied(format!("{error:?}")))?;
        let mut broker = broker_for_binding(&trust, DEFAULT_POLICY_VERSION);
        broker
            .grant_allow_once_bound(grant_id.clone(), binding.clone())
            .map_err(|error| HostError::CapabilityDenied(error.to_string()))?;
        self.insert_grant_broker(grant_id, broker)?;
        Ok(binding)
    }

    pub fn revoke_grant(&self, grant_id: &str) -> Result<(), HostError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| HostError::Protocol("host state lock poisoned".into()))?;
        if state.grant_brokers.remove(grant_id).is_none() {
            return Err(HostError::CapabilityDenied("unknown grant".into()));
        }
        Ok(())
    }

    pub fn authorize_spec(&self, spec: &ScriptSpec) -> Result<AuthorizedExecutionSpec, HostError> {
        self.authorize_for_endpoint(spec, EndpointKind::OneshotExecute)
    }

    pub(super) fn authorize_for_endpoint(
        &self,
        spec: &ScriptSpec,
        endpoint: EndpointKind,
    ) -> Result<AuthorizedExecutionSpec, HostError> {
        Self::reject_client_trust_claims(spec)?;
        if endpoint == EndpointKind::AlfredQuery && spec.request_mode == Some(RequestMode::Execute)
        {
            return Err(HostError::CapabilityDenied(
                "QueryAlfredFilter cannot execute non-query request_mode".into(),
            ));
        }
        let default_effect = match endpoint {
            EndpointKind::AlfredQuery => EffectClass::Pure,
            EndpointKind::PersistentWorker if spec.request_mode == Some(RequestMode::Query) => {
                EffectClass::Pure
            }
            EndpointKind::PersistentWorker | EndpointKind::OneshotExecute => {
                EffectClass::Reversible
            }
        };
        let authorized = build_authorized_execution_spec_for_effect(
            spec,
            self.config.timeout,
            &self.config.controlled_path,
            default_effect,
        )?;
        let request = &authorized.request;
        Self::require_active_policy(&request.policy_version)?;

        let is_non_pure_or_risk_flagged = request.effect != EffectClass::Pure
            || request.sensitive
            || request.batch
            || request.cross_boundary_write;

        if endpoint == EndpointKind::AlfredQuery && is_non_pure_or_risk_flagged {
            return Err(HostError::CapabilityDenied(
                "QueryAlfredFilter only permits pure read-only queries".into(),
            ));
        }

        if spec.request_mode == Some(RequestMode::Query) && is_non_pure_or_risk_flagged {
            return Err(HostError::CapabilityDenied(
                "RequestMode::Query forbids non-pure or risk-flagged script execution".into(),
            ));
        }

        if let Some(grant_token) = spec.grant_token.as_ref() {
            if is_non_pure_or_risk_flagged
                && grant_token.claims.approval_source != GrantApprovalSource::UserApproved
            {
                return Err(HostError::CapabilityDenied(
                    "static_allowed grant token is forbidden for non-pure or risk-flagged execution"
                        .into(),
                ));
            }
            if let Some(raw_grant_id) = spec.grant_id.as_deref() {
                let grant_id = Self::validate_grant_id(raw_grant_id.to_owned())?;
                if grant_id != grant_token.claims.grant_id {
                    return Err(HostError::CapabilityDenied(
                        "grant_id does not match signed grant_token".into(),
                    ));
                }
            }
            let mut state = self
                .state
                .lock()
                .map_err(|_| HostError::Protocol("host state lock poisoned".into()))?;
            verify_core_grant_token(
                &self.grant_mac_key,
                grant_token,
                &authorized,
                now_ms(),
                &mut state.used_nonces,
            )?;
            return Ok(authorized);
        }

        if let Some(raw_grant_id) = spec.grant_id.as_deref() {
            let grant_id = Self::validate_grant_id(raw_grant_id.to_owned())?;
            let mut state = self
                .state
                .lock()
                .map_err(|_| HostError::Protocol("host state lock poisoned".into()))?;
            let decision = {
                let Some(broker) = state.grant_brokers.get_mut(&grant_id) else {
                    return Err(HostError::CapabilityDenied("unknown grant".into()));
                };
                let decision = broker.authorize(&grant_id, request, now_ms());
                if broker.list_grants().is_empty() {
                    state.grant_brokers.remove(&grant_id);
                }
                decision
            };
            return match decision {
                AuthorizationDecision::Allowed => Ok(authorized),
                other => Err(HostError::CapabilityDenied(format!("{other:?}"))),
            };
        }

        // Ungranted execution is strictly restricted to read-only pure queries.
        // Never self-issue a grant for non-pure, confirmation-flagged, or
        // omitted-effect execution requests.
        let is_pure_query = match endpoint {
            EndpointKind::AlfredQuery => spec.request_mode != Some(RequestMode::Execute),
            EndpointKind::PersistentWorker | EndpointKind::OneshotExecute => {
                spec.request_mode == Some(RequestMode::Query)
                    && spec.effect == Some(EffectClass::Pure)
            }
        };
        if !is_pure_query
            || request.effect != EffectClass::Pure
            || request.sensitive
            || request.batch
            || request.cross_boundary_write
        {
            return Err(HostError::CapabilityDenied(format!(
                "explicit Core-issued grant required for {:?} execution",
                request.effect
            )));
        }

        let binding = trust_binding_from_request(request)?;
        let mut broker = broker_for_binding(&binding, DEFAULT_POLICY_VERSION);
        match broker.authorize("", request, now_ms()) {
            AuthorizationDecision::Allowed => Ok(authorized),
            decision => Err(HostError::CapabilityDenied(format!("{decision:?}"))),
        }
    }

    fn reject_client_trust_claims(spec: &ScriptSpec) -> Result<(), HostError> {
        if spec.quarantined || !spec.enabled || spec.explicitly_allowed {
            return Err(HostError::CapabilityDenied(
                "client trust claims cannot change host policy".into(),
            ));
        }
        Ok(())
    }

    fn require_active_policy(policy_version: &str) -> Result<(), HostError> {
        if policy_version != DEFAULT_POLICY_VERSION {
            return Err(HostError::CapabilityDenied(format!(
                "policy_version `{policy_version}` does not match active host policy `{DEFAULT_POLICY_VERSION}`"
            )));
        }
        Ok(())
    }

    fn validate_grant_id(grant_id: String) -> Result<String, HostError> {
        if grant_id.is_empty()
            || grant_id != grant_id.trim()
            || grant_id.chars().any(char::is_control)
        {
            return Err(HostError::CapabilityDenied(
                "grant_id must be a non-empty trimmed identifier".into(),
            ));
        }
        Ok(grant_id)
    }

    fn insert_grant_broker(
        &self,
        grant_id: String,
        broker: CapabilityBroker,
    ) -> Result<(), HostError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| HostError::Protocol("host state lock poisoned".into()))?;
        if state.grant_brokers.contains_key(&grant_id) {
            return Err(HostError::CapabilityDenied(
                "grant id already exists".into(),
            ));
        }
        if state.grant_brokers.len() >= MAX_GRANTS {
            return Err(HostError::CapabilityDenied(
                "grant table limit reached".into(),
            ));
        }
        state.grant_brokers.insert(grant_id, broker);
        Ok(())
    }
}
