//! External workflow authorization, confirmation handoff, and execution auditing.

use crate::{
    executor::{ExecutionEffect, ExecutionOutcome},
    kernel::{KernelError, MutableState, PendingExecution, PermissionChoice, SparkflowKernel},
    kernel_helpers::{
        WorkflowTrustMetadata, build_trust_binding, effective_external_signer,
        execution_effect_from_class, external_authorization_request, sanitize_audit_workflow_id,
        unix_seconds, validate_external_trust_metadata,
    },
};
use sparkflow_core_capability::{
    AuthorizationDecision, AuthorizationRequest, CapabilityBroker, DenialReason,
    GrantApprovalSource, Policy, Signature,
};
use sparkflow_ui_protocol::{
    KeyboardReducer, KeyboardState, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot,
    validate_snapshot,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

const MAX_EXTERNAL_BROKERS: usize = 256;
const MAX_EXTERNAL_GRANTS: usize = 1_024;

pub type ExternalWorkflowTrust = WorkflowTrustMetadata;

#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum ExternalAuthorization {
    Authorized {
        grant_id: String,
        audit_event_id: String,
        approval_source: GrantApprovalSource,
    },
    ConfirmationRequired {
        snapshot: UiStateSnapshot,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedExternalExecution {
    pub workflow_id: String,
    pub trust: WorkflowTrustMetadata,
    pub effect: ExecutionEffect,
    pub resource: String,
    pub raw_parameters: serde_json::Value,
    pub grant_id: String,
    pub approval_source: GrantApprovalSource,
    pub choice: PermissionChoice,
    pub workflow_hash: String,
    pub dependency_lock_hash: String,
    pub audit_event_id: String,
}

#[derive(Clone, Debug)]
pub(crate) struct PendingExternalWorkflow {
    pub(crate) trust: WorkflowTrustMetadata,
    pub(crate) effect: ExecutionEffect,
    pub(crate) resource: String,
    pub(crate) raw_parameters: serde_json::Value,
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveExternalGrant {
    pub(crate) grant_id: String,
    pub(crate) policy_version: String,
    pub(crate) approval_source: GrantApprovalSource,
}

#[derive(Debug, Default)]
pub(crate) struct BoundedExternalGrants {
    grants: HashMap<String, ActiveExternalGrant>,
    order: VecDeque<String>,
}

impl BoundedExternalGrants {
    pub(crate) fn get(&self, key: &str) -> Option<&ActiveExternalGrant> {
        self.grants.get(key)
    }

    pub(crate) fn insert(&mut self, key: String, grant: ActiveExternalGrant) {
        if !self.grants.contains_key(&key) {
            if self.grants.len() >= MAX_EXTERNAL_GRANTS
                && let Some(oldest) = self.order.pop_front()
            {
                self.grants.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.grants.insert(key, grant);
    }

    pub(crate) fn remove(&mut self, key: &str) {
        if self.grants.remove(key).is_some() {
            self.order.retain(|item| item != key);
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ExternalBrokerPool {
    brokers: HashMap<(String, String, bool), CapabilityBroker>,
    order: VecDeque<(String, String, bool)>,
}

impl ExternalBrokerPool {
    pub(crate) fn get_or_insert(
        &mut self,
        signer: &str,
        policy_version: &str,
        workflow_hash: &str,
        verified_signature: bool,
    ) -> &mut CapabilityBroker {
        let key = (
            signer.to_owned(),
            policy_version.to_owned(),
            verified_signature,
        );
        if !self.brokers.contains_key(&key) {
            if self.brokers.len() >= MAX_EXTERNAL_BROKERS
                && let Some(oldest) = self.order.pop_front()
            {
                self.brokers.remove(&oldest);
            }
            let broker = CapabilityBroker::new(
                Signature {
                    signer: signer.to_owned(),
                    algorithm: if verified_signature {
                        "verified-external-trust".into()
                    } else {
                        "unverified-local".into()
                    },
                    value: workflow_hash.to_owned(),
                },
                Policy {
                    version: policy_version.to_owned(),
                    allow_pure: true,
                    allow_reversible: verified_signature,
                    sensitive_capabilities: Vec::new(),
                },
            );
            self.brokers.insert(key.clone(), broker);
            self.order.push_back(key.clone());
        }
        self.brokers
            .get_mut(&key)
            .expect("external broker inserted")
    }

    #[cfg(test)]
    pub(crate) fn signature_for(
        &self,
        signer: &str,
        policy_version: &str,
        verified_signature: bool,
    ) -> Option<Signature> {
        self.brokers
            .get(&(
                signer.to_owned(),
                policy_version.to_owned(),
                verified_signature,
            ))
            .map(|broker| broker.signature().clone())
    }
}

fn external_grant_key(signer: &str, workflow_id: &str, resource: &str) -> String {
    format!("{signer}\0{workflow_id}\0{resource}")
}

impl SparkflowKernel {
    /// Authorizes an external workflow (such as an isolated plugin or WASM command)
    /// against a canonical SHA-256 trust binding, surfacing the four-button
    /// `PermissionConfirm` modal when high-risk confirmation is required.
    pub fn authorize_external_workflow(
        &self,
        seq: u64,
        workflow_id: &str,
        trust: &WorkflowTrustMetadata,
        effect: ExecutionEffect,
        resource: &str,
        raw_parameters: serde_json::Value,
    ) -> Result<ExternalAuthorization, KernelError> {
        let request = external_authorization_request(
            workflow_id,
            trust,
            effect,
            resource,
            raw_parameters.clone(),
        )?;
        let trimmed_id = workflow_id.trim();
        let audit_workflow_id = sanitize_audit_workflow_id(trimmed_id);
        let trimmed_resource = resource.trim();

        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        let latest = mutable.sequencer.latest_sequence();
        if seq <= latest {
            return Err(KernelError::StaleIntent {
                sequence: seq,
                latest,
            });
        }
        let _ = mutable.sequencer.accept(&UiIntent::new(
            seq,
            UiIntentKind::Execute {
                workflow_id: trimmed_id.to_owned(),
            },
        ));
        self.sync_latest_sequence(mutable.sequencer.latest_sequence());
        mutable.approved_external = None;
        mutable.last_outcome = None;

        if self
            .capabilities
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .kill_switch_active()
        {
            return Err(KernelError::Snapshot(
                "capability denied: KillSwitch".into(),
            ));
        }

        let grant_key = external_grant_key(&request.signer, trimmed_id, &request.resource);
        if let Some(existing) = mutable.active_external_grants.get(&grant_key).cloned() {
            if existing.policy_version != request.policy_version {
                self.audit.append_value(
                    "external_workflow.denied",
                    serde_json::json!({
                        "workflow_id": &audit_workflow_id,
                        "signer": request.signer,
                        "policy_version": request.policy_version,
                        "workflow_hash": request.workflow_hash,
                        "dependency_lock_hash": request.dependency_lock_hash,
                        "resource": request.resource,
                        "reason": "BindingMismatch",
                    }),
                )?;
                return Err(KernelError::Snapshot(
                    "capability denied: BindingMismatch".into(),
                ));
            }
            let decision = self.authorize_external_with_pool(
                &existing.grant_id,
                &request,
                trust.verified_signature,
            )?;
            match decision {
                AuthorizationDecision::Allowed => {
                    let record = self.audit.append_value(
                        "external_workflow.authorized",
                        serde_json::json!({
                            "workflow_id": &audit_workflow_id,
                            "signer": request.signer,
                            "verified_signature": trust.verified_signature,
                            "policy_version": request.policy_version,
                            "workflow_hash": request.workflow_hash,
                            "dependency_lock_hash": request.dependency_lock_hash,
                            "resource": request.resource,
                            "grant_id": existing.grant_id,
                            "approval_source": existing.approval_source,
                            "reused_grant": true,
                        }),
                    )?;
                    return Ok(ExternalAuthorization::Authorized {
                        grant_id: existing.grant_id,
                        audit_event_id: record.id.to_string(),
                        approval_source: existing.approval_source,
                    });
                }
                AuthorizationDecision::Denied(DenialReason::ExpiredGrant)
                | AuthorizationDecision::RequiresConfirmation { .. } => {
                    mutable.active_external_grants.remove(&grant_key);
                }
                AuthorizationDecision::Denied(reason) => {
                    self.audit.append_value(
                        "external_workflow.denied",
                        serde_json::json!({
                            "workflow_id": &audit_workflow_id,
                            "signer": request.signer,
                            "verified_signature": trust.verified_signature,
                            "policy_version": request.policy_version,
                            "workflow_hash": request.workflow_hash,
                            "dependency_lock_hash": request.dependency_lock_hash,
                            "resource": request.resource,
                            "reason": format!("{reason:?}"),
                        }),
                    )?;
                    return Err(KernelError::Snapshot(format!(
                        "capability denied: {reason:?}"
                    )));
                }
            }
        }

        let static_grant_id = format!("external-static:{seq}:{}", request.resource);
        let decision = self.authorize_external_with_pool(
            &static_grant_id,
            &request,
            trust.verified_signature,
        )?;
        match decision {
            AuthorizationDecision::Allowed => {
                let record = self.audit.append_value(
                    "external_workflow.authorized",
                    serde_json::json!({
                        "workflow_id": &audit_workflow_id,
                        "signer": request.signer,
                        "verified_signature": trust.verified_signature,
                        "policy_version": request.policy_version,
                        "workflow_hash": request.workflow_hash,
                        "dependency_lock_hash": request.dependency_lock_hash,
                        "resource": request.resource,
                        "grant_id": static_grant_id,
                        "approval_source": GrantApprovalSource::StaticAllowed,
                        "reused_grant": false,
                    }),
                )?;
                Ok(ExternalAuthorization::Authorized {
                    grant_id: static_grant_id,
                    audit_event_id: record.id.to_string(),
                    approval_source: GrantApprovalSource::StaticAllowed,
                })
            }
            AuthorizationDecision::RequiresConfirmation { reason } => {
                self.audit.append_value(
                    "external_workflow.confirmation_required",
                    serde_json::json!({
                        "workflow_id": &audit_workflow_id,
                        "signer": request.signer,
                        "verified_signature": trust.verified_signature,
                        "policy_version": request.policy_version,
                        "workflow_hash": request.workflow_hash,
                        "dependency_lock_hash": request.dependency_lock_hash,
                        "resource": request.resource,
                        "reason": format!("{reason:?}"),
                    }),
                )?;
                let query = mutable.reducer.state().search_query.clone();
                let return_selected_index = mutable.reducer.state().selected_index;
                let effective_effect = execution_effect_from_class(request.effect);
                mutable.pending = Some(PendingExecution {
                    workflow_id: trimmed_id.to_owned(),
                    request,
                    return_selected_index,
                    display_title: None,
                    external: Some(PendingExternalWorkflow {
                        trust: trust.clone(),
                        effect: effective_effect,
                        resource: trimmed_resource.to_owned(),
                        raw_parameters,
                    }),
                    batch_paths: None,
                });
                mutable.reducer = KeyboardReducer::new(
                    KeyboardState::permission_confirm(4).with_search_query(query),
                );
                mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                    false,
                    format!("需要确认外部工作流 {audit_workflow_id}"),
                ));
                let snapshot = self.build_snapshot_locked(&mutable, seq);
                validate_snapshot(&snapshot, &UiLimits::default())
                    .map_err(|error| KernelError::Snapshot(error.to_string()))?;
                self.state.store(Arc::new(snapshot.clone()));
                Ok(ExternalAuthorization::ConfirmationRequired { snapshot })
            }
            AuthorizationDecision::Denied(reason) => {
                self.audit.append_value(
                    "external_workflow.denied",
                    serde_json::json!({
                        "workflow_id": &audit_workflow_id,
                        "signer": request.signer,
                        "verified_signature": trust.verified_signature,
                        "policy_version": request.policy_version,
                        "workflow_hash": request.workflow_hash,
                        "dependency_lock_hash": request.dependency_lock_hash,
                        "resource": request.resource,
                        "reason": format!("{reason:?}"),
                    }),
                )?;
                Err(KernelError::Snapshot(format!(
                    "capability denied: {reason:?}"
                )))
            }
        }
    }

    /// Takes the most recently user-approved external workflow execution after a
    /// `PermissionDecision` / `confirm_pending` approval so the host can run it.
    pub fn take_approved_external_workflow(&self) -> Option<ApprovedExternalExecution> {
        self.mutable
            .lock()
            .ok()
            .and_then(|mut guard| guard.approved_external.take())
    }

    /// Appends a tamper-evident `external_workflow.executed` audit entry for an
    /// isolated plugin/WASM execution and updates `last_outcome`.
    pub fn record_external_execution(
        &self,
        workflow_id: &str,
        trust: &WorkflowTrustMetadata,
        outcome: ExecutionOutcome,
        details: serde_json::Value,
    ) -> Result<(), KernelError> {
        let (workflow_hash, dependency_lock_hash) =
            validate_external_trust_metadata(workflow_id, trust)?;
        let trimmed_id = workflow_id.trim();
        let audit_workflow_id = sanitize_audit_workflow_id(trimmed_id);
        let effective_signer = effective_external_signer(&trust.signer, trust.verified_signature);
        self.audit.append_value(
            "external_workflow.executed",
            serde_json::json!({
                "workflow_id": audit_workflow_id,
                "signer": effective_signer,
                "verified_signature": trust.verified_signature,
                "policy_version": trust.policy_version.trim(),
                "workflow_hash": workflow_hash,
                "dependency_lock_hash": dependency_lock_hash,
                "executed": outcome.executed,
                "message": outcome.message,
                "details": details,
            }),
        )?;
        let mut mutable = self.mutable.lock().map_err(|_| KernelError::Poisoned)?;
        mutable.last_outcome = Some(outcome);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn external_broker_signature(
        &self,
        signer: &str,
        policy_version: &str,
        verified_signature: bool,
    ) -> Option<Signature> {
        self.external_brokers
            .lock()
            .ok()
            .and_then(|pool| pool.signature_for(signer, policy_version, verified_signature))
    }

    fn authorize_external_with_pool(
        &self,
        grant_id: &str,
        request: &AuthorizationRequest,
        verified_signature: bool,
    ) -> Result<AuthorizationDecision, KernelError> {
        let mut pool = self
            .external_brokers
            .lock()
            .map_err(|_| KernelError::Poisoned)?;
        let broker = pool.get_or_insert(
            &request.signer,
            &request.policy_version,
            &request.workflow_hash,
            verified_signature,
        );
        broker.register_capability(request.capability.clone());
        Ok(broker.authorize(grant_id, request, unix_seconds()))
    }

    pub(crate) fn complete_external_permission_locked(
        &self,
        mutable: &mut MutableState,
        sequence: u64,
        choice: PermissionChoice,
        workflow_id: String,
        request: AuthorizationRequest,
        ext: PendingExternalWorkflow,
    ) -> Result<(), KernelError> {
        let verified_signature = ext.trust.verified_signature;
        let audit_workflow_id = sanitize_audit_workflow_id(&workflow_id);
        if matches!(choice, PermissionChoice::Reject) {
            let _ = self.authorize_external_with_pool(
                &format!("rejected:{sequence}:{}", request.resource),
                &request,
                verified_signature,
            )?;
            self.audit.append_value(
                "capability.rejected",
                serde_json::json!({
                    "action": request.resource,
                    "workflow_id": &audit_workflow_id,
                    "signer": request.signer,
                    "verified_signature": verified_signature,
                    "policy_version": request.policy_version,
                    "workflow_hash": request.workflow_hash,
                    "dependency_lock_hash": request.dependency_lock_hash,
                    "external": true,
                }),
            )?;
            mutable.approved_external = None;
            mutable.last_outcome = Some(ExecutionOutcome::keep_open(
                false,
                format!("已拒绝外部工作流 {audit_workflow_id}"),
            ));
            return Ok(());
        }

        if self
            .capabilities
            .lock()
            .map_err(|_| KernelError::Poisoned)?
            .kill_switch_active()
        {
            return Err(KernelError::Snapshot(
                "capability denied: KillSwitch".into(),
            ));
        }

        let trust_binding = build_trust_binding(&request)?;
        let binding = trust_binding
            .grant_binding()
            .map_err(|error| KernelError::Snapshot(format!("{error:?}")))?;
        let grant_id = format!("user-grant-{sequence}-{}", request.resource);
        {
            let mut pool = self
                .external_brokers
                .lock()
                .map_err(|_| KernelError::Poisoned)?;
            let broker = pool.get_or_insert(
                &request.signer,
                &request.policy_version,
                &request.workflow_hash,
                verified_signature,
            );
            broker.register_capability(request.capability.clone());
            match choice {
                PermissionChoice::AllowOnce => {
                    broker.grant_allow_once_bound(grant_id.clone(), binding)
                }
                PermissionChoice::SessionTtl => broker.grant_session_ttl_bound(
                    grant_id.clone(),
                    unix_seconds().saturating_add(900),
                    unix_seconds(),
                    binding,
                ),
                PermissionChoice::ScopedTrust => {
                    broker.grant_scoped_trust(grant_id.clone(), trust_binding)
                }
                PermissionChoice::Reject => Ok(()),
            }
            .map_err(|error| KernelError::Snapshot(error.to_string()))?;
            if !matches!(
                broker.authorize(&grant_id, &request, unix_seconds()),
                AuthorizationDecision::Allowed
            ) {
                return Err(KernelError::Snapshot(
                    "external capability authorization failed".into(),
                ));
            }
        }
        if !matches!(choice, PermissionChoice::AllowOnce) {
            let grant_key = external_grant_key(&request.signer, &workflow_id, &request.resource);
            mutable.active_external_grants.insert(
                grant_key,
                ActiveExternalGrant {
                    grant_id: grant_id.clone(),
                    policy_version: request.policy_version.clone(),
                    approval_source: GrantApprovalSource::UserApproved,
                },
            );
        }
        let audit_record = self.audit.append_value(
            "capability.allowed",
            serde_json::json!({
                "action": request.resource,
                "workflow_id": &audit_workflow_id,
                "signer": request.signer,
                "verified_signature": verified_signature,
                "policy_version": request.policy_version,
                "choice": format!("{choice:?}"),
                "grant_id": grant_id,
                "approval_source": GrantApprovalSource::UserApproved,
                "workflow_hash": request.workflow_hash,
                "dependency_lock_hash": request.dependency_lock_hash,
                "external": true,
            }),
        )?;
        mutable.approved_external = Some(ApprovedExternalExecution {
            workflow_id: workflow_id.clone(),
            trust: ext.trust,
            effect: ext.effect,
            resource: ext.resource,
            raw_parameters: ext.raw_parameters,
            grant_id,
            approval_source: GrantApprovalSource::UserApproved,
            choice,
            workflow_hash: request.workflow_hash,
            dependency_lock_hash: request.dependency_lock_hash,
            audit_event_id: audit_record.id.to_string(),
        });
        mutable.last_outcome = Some(ExecutionOutcome::keep_open(
            false,
            format!("已授权外部工作流 {audit_workflow_id}"),
        ));
        Ok(())
    }
}
