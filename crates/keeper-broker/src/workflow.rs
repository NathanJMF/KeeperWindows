//! Reviewed multi-step workflow orchestrator (`workflow_request`, `workflow_status`, `workflow_run`)
//! enforcing workflow-only token issuance, SQLite `reviewed_workflows` digest consistency,
//! deterministic UUIDv5 write receipts, `{step}` / `$from` capture bindings, and delegation to
//! [`GuestAccess`] / [`ConsoleAccess`] / HTTPS write results.

use keeper_core::json_guard::canonical_json_ascii;
use keeper_core::origin::Destination;
use keeper_core::protocol::ErrorCode;
use keeper_core::usage::{
    CaptureValue, CredentialUse, WorkflowManifest, WorkflowStep, WorkflowStepKind,
};
use keeper_policy::{
    now_unix_secs, verifier, Attribution, BeginActivity, ClaimOutcome, FinishActivity, Grant,
    GrantStore, GuestAutoApprovalKey, Item, ReviewActionKey, Scope, ScopedAutoApprovalKey,
};
use keeper_transports::contract::{HttpsResultRequest, TransportError};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::console::ConsoleAccess;
use crate::error::{protocol_error_to_json, BrokerResult};
use crate::guest::GuestAccess;
use crate::scoped::{
    replace_origin_pin, value_uses_secret_template, BrokerRequestContext, CallerIdentity,
    PendingPinCommit, ScopedBroker,
};
use crate::util::{
    opt_string_field, proto_err, reject_unknown_keys, req_nonempty_str, req_uuid_field,
    scrub_detail, sha256_hex, uuid_str,
};

/// Maximum tracked reviewed workflows per broker (`MAX_WORKFLOWS = 16`).
pub const MAX_WORKFLOWS: usize = 16;
/// Default workflow lifetime in minutes (`60`).
pub const DEFAULT_WORKFLOW_MINUTES: u32 = 60;

#[derive(Debug, Clone)]
struct WorkflowRecord {
    manifest: WorkflowManifest,
    digest: String,
    token_id: Uuid,
    generation: u64,
    credential_revision: String,
    uid: i64,
    os_sid: Option<String>,
    origin: String,
    pending_cert_pin: Option<PendingPinCommit>,
    receipts: BTreeMap<String, Uuid>,
    completed: HashSet<String>,
    captures: HashMap<String, CaptureValue>,
    expires_at: Instant,
}

type PendingWorkflowKey = (String, Option<Uuid>);

#[derive(Debug, Default)]
struct WorkflowState {
    workflows: HashMap<(Uuid, Uuid), WorkflowRecord>,
    pending: HashSet<PendingWorkflowKey>,
    clock_offset: Duration,
}

struct PendingWorkflowGuard {
    state: Arc<Mutex<WorkflowState>>,
    key: PendingWorkflowKey,
}

impl Drop for PendingWorkflowGuard {
    fn drop(&mut self) {
        self.state.lock().pending.remove(&self.key);
    }
}

impl WorkflowState {
    fn now(&self) -> Instant {
        Instant::now() + self.clock_offset
    }

    fn prune(&mut self) {
        let now = self.now();
        self.workflows.retain(|_, wf| wf.expires_at > now);
    }
}

/// Multi-step reviewed workflow coordinator combining [`ScopedBroker`], [`ConsoleAccess`], and
/// [`GuestAccess`].
#[derive(Clone)]
pub struct WorkflowAccess {
    scoped: ScopedBroker,
    console: ConsoleAccess,
    guest: GuestAccess,
    state: Arc<Mutex<WorkflowState>>,
}

impl WorkflowAccess {
    /// Creates a [`WorkflowAccess`] coordinator around shared broker, console, and guest state.
    pub fn new(scoped: ScopedBroker, console: ConsoleAccess, guest: GuestAccess) -> Self {
        Self {
            scoped,
            console,
            guest,
            state: Arc::new(Mutex::new(WorkflowState::default())),
        }
    }

    /// Advances the internal workflow expiration clock for deterministic tests.
    pub fn advance_clock(&self, delta: Duration) {
        self.state.lock().clock_offset += delta;
    }

    /// Dispatches `workflow_request`, `workflow_status`, or `workflow_run` returning wire JSON.
    pub async fn handle_request(&self, req_val: Value, ctx: BrokerRequestContext) -> Value {
        let mut secrets = Vec::new();
        let res = self.handle_inner(&req_val, &ctx, &mut secrets).await;
        let borrowed: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
        match res {
            Ok(val) => val,
            Err(err) => protocol_error_to_json(&err.into_protocol_error(&borrowed), &borrowed),
        }
    }

    async fn handle_inner(
        &self,
        req_val: &Value,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let env = self.scoped.parse_and_check_request(req_val, ctx).await?;

        let _ = self.scoped.charge_rate_limit(
            &ctx.caller,
            &env.attribution,
            env.token.as_deref(),
            &ctx.client_key,
            true,
        )?;

        match env.operation {
            "workflow_request" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "request",
                        "enrollment",
                        "context",
                    ],
                )?;
                let manifest_val = env.obj.get("request").ok_or_else(|| {
                    proto_err(ErrorCode::InvalidRequest, "request manifest is required.")
                })?;
                let manifest: WorkflowManifest = serde_json::from_value(manifest_val.clone())
                    .map_err(|e| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            format!("Invalid workflow manifest: {e}"),
                        )
                    })?;
                manifest.validate()?;
                let enrollment = env.obj.get("enrollment");
                self.request_workflow(
                    env.token.as_deref(),
                    manifest,
                    enrollment,
                    ctx,
                    &env.attribution,
                )
                .await
            }
            "workflow_status" => {
                reject_unknown_keys(
                    env.obj,
                    &["version", "operation", "token", "workflow", "context"],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    false,
                )?;
                let wf_id = req_uuid_field(env.obj, "workflow")?;
                self.status_workflow(&grant, &ctx.caller, wf_id)
            }
            "workflow_run" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "workflow",
                        "step",
                        "context",
                    ],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    true,
                )?;
                let wf_id = req_uuid_field(env.obj, "workflow")?;
                let step_name = req_nonempty_str(env.obj, "step")?.to_owned();
                self.run_step(
                    grant,
                    ctx,
                    &env.attribution,
                    wf_id,
                    &step_name,
                    req_val,
                    secrets_out,
                )
                .await
            }
            other => Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported workflow operation: {other}."),
            )
            .into()),
        }
    }

    async fn request_workflow(
        &self,
        token: Option<&str>,
        manifest: WorkflowManifest,
        enrollment: Option<&Value>,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
    ) -> BrokerResult<Value> {
        let origin_url = Destination::parse_https_origin(&manifest.origin)?.url();
        let digest = sha256_hex(
            canonical_json_ascii(&serde_json::to_value(&manifest).unwrap_or(Value::Null))?
                .as_bytes(),
        );
        let ttl_minutes = manifest.minutes.unwrap_or(DEFAULT_WORKFLOW_MINUTES);
        let needs_https_body = workflow_needs_https_body(&manifest);

        let (mut grant, pending_workflow_draft, resume_access, curr_rev, pending_key) =
            if let Some(enroll_val) = enrollment {
                let cred = token.ok_or_else(|| {
                    proto_err(
                        ErrorCode::TokenRequired,
                        "Workflow enrollment requires a token credential.",
                    )
                })?;
                let enroll_obj = enroll_val.as_object().ok_or_else(|| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        "enrollment must be a JSON object.",
                    )
                })?;
                reject_unknown_keys(enroll_obj, &["identity", "project"])?;
                let identity =
                    opt_string_field(enroll_obj, "identity")?.unwrap_or("workflow-agent");
                let project = opt_string_field(enroll_obj, "project")?.unwrap_or("workflow");
                let hashed = verifier(cred)?;
                let now = now_unix_secs();

                let already_registered = {
                    let st = self.scoped.lock_state();
                    st.grants.id_for_verifier(&hashed).is_some()
                };

                if !already_registered {
                    let mut uses = vec![CredentialUse::HttpsResults];
                    if needs_https_body {
                        uses.push(CredentialUse::HttpsBody);
                    }
                    let item = Item {
                        vault: Some(manifest.vault),
                        entry: Some(manifest.entry),
                        label: None,
                        metadata: false,
                        action: None,
                        username: false,
                        url: false,
                        notes: false,
                        group: None,
                        edits: Vec::new(),
                        uses,
                        origins: vec![origin_url.clone()],
                    }
                    .validated()?;

                    let mut st = self.scoped.lock_state();
                    if st.workspace.session(manifest.vault).is_none() {
                        return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
                    }
                    // Queue paused workflow-only enrollment with `resume_access: true` instead of
                    // failing immediately with `Paused` (matching Linux `workflow.py:234-236`).
                    let resume_access = st.workspace.paused;
                    let curr_rev = st
                        .workspace
                        .credential_revision(manifest.vault, manifest.entry)
                        .ok_or_else(|| {
                            proto_err(ErrorCode::Ineligible, "Vault entry is unavailable.")
                        })?;
                    let crate::scoped::BrokerState {
                        workspace,
                        grants,
                        activity,
                    } = &mut *st;
                    let draft = grants.workflow_candidate(
                        workspace,
                        activity,
                        cred,
                        ctx.caller.uid,
                        ctx.caller.os_sid.as_deref(),
                        identity,
                        project,
                        attribution.clone(),
                        item,
                        (manifest.id, digest.clone()),
                        now,
                    )?;
                    (
                        draft.clone(),
                        Some(draft),
                        resume_access,
                        curr_rev,
                        (hashed, None),
                    )
                } else {
                    let existing_grant =
                        self.scoped
                            .require_active_grant(&ctx.caller, token, true, true)?;
                    if existing_grant.workflow.is_none()
                        || existing_grant.identity != identity.trim()
                        || existing_grant.project != project
                    {
                        return Err(proto_err(
                            ErrorCode::Ineligible,
                            "Token enrollment does not match existing workflow token.",
                        )
                        .into());
                    }
                    if existing_grant.workflow.as_ref() != Some(&(manifest.id, digest.clone())) {
                        return Err(proto_err(
                            ErrorCode::ReceiptConflict,
                            "Workflow token is already bound to a different workflow.",
                        )
                        .into());
                    }
                    let curr_rev = {
                        let st = self.scoped.lock_state();
                        if st.workspace.session(manifest.vault).is_none() {
                            return Err(
                                proto_err(ErrorCode::Unavailable, "Vault is locked.").into()
                            );
                        }
                        st.workspace
                            .credential_revision(manifest.vault, manifest.entry)
                            .ok_or_else(|| {
                                proto_err(ErrorCode::Ineligible, "Vault entry is unavailable.")
                            })?
                    };
                    let tok_key = uuid_str(existing_grant.id);
                    (
                        existing_grant,
                        None,
                        false,
                        curr_rev,
                        (tok_key, Some(manifest.id)),
                    )
                }
            } else {
                let grant = self
                    .scoped
                    .require_active_grant(&ctx.caller, token, true, true)?;
                if let Some(ref bound) = grant.workflow {
                    if bound != &(manifest.id, digest.clone()) {
                        return Err(proto_err(
                            ErrorCode::ReceiptConflict,
                            "Workflow token is already bound to a different workflow.",
                        )
                        .into());
                    }
                }
                let curr_rev = {
                    let st = self.scoped.lock_state();
                    if st.workspace.session(manifest.vault).is_none() {
                        return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
                    }
                    st.workspace
                        .credential_revision(manifest.vault, manifest.entry)
                        .ok_or_else(|| {
                            proto_err(ErrorCode::Ineligible, "Vault entry is unavailable.")
                        })?
                };
                let tok_key = uuid_str(grant.id);
                (grant, None, false, curr_rev, (tok_key, Some(manifest.id)))
            };

        let row_matches_base = |s: &Scope| -> bool {
            s.vault == manifest.vault
                && s.entry == Some(manifest.entry)
                && s.uses.contains(&CredentialUse::HttpsResults)
                && (!needs_https_body || s.uses.contains(&CredentialUse::HttpsBody))
                && s.origins.iter().any(|o| o == &origin_url)
        };
        let row_matches_rev = |g: &Grant| -> bool {
            g.scope.iter().any(|s| {
                row_matches_base(s) && s.use_revision.as_deref() == Some(curr_rev.as_str())
            })
        };

        if pending_workflow_draft.is_none() && !row_matches_rev(&grant) {
            let mut st = self.scoped.lock_state();
            let crate::scoped::BrokerState {
                workspace,
                grants,
                activity,
            } = &mut *st;
            if let Some(updated) = grants.refresh_rotated_credential(
                workspace,
                activity,
                grant.id,
                manifest.vault,
                manifest.entry,
                &curr_rev,
                now_unix_secs(),
            )? {
                grant = updated;
            }
            if !row_matches_rev(&grant) {
                if grant.scope.iter().any(|s| {
                    row_matches_base(s) && s.use_revision.as_deref() != Some(curr_rev.as_str())
                }) {
                    return Err(proto_err(
                        ErrorCode::CredentialChanged,
                        "Entry credentials changed since approval.",
                    )
                    .into());
                }
                return Err(proto_err(
                    ErrorCode::Ineligible,
                    "Token does not approve workflow origin or entry.",
                )
                .into());
            }
        }

        let workflow_key = (grant.id, manifest.id);
        // Check existing idempotent workflow state and enforce active + pending <= MAX_WORKFLOWS.
        let _pending_guard = {
            let mut ws = self.state.lock();
            ws.prune();
            if let Some(existing) = ws.workflows.get(&workflow_key) {
                let stale = existing.credential_revision != curr_rev
                    || existing.generation != grant.generation;
                if stale {
                    ws.workflows.remove(&workflow_key);
                } else {
                    if existing.digest != digest {
                        return Err(proto_err(
                            ErrorCode::ReceiptConflict,
                            "Workflow ID already exists with different steps.",
                        )
                        .into());
                    }
                    if existing.token_id != grant.id
                        || existing.uid != ctx.caller.uid
                        || existing.os_sid != ctx.caller.os_sid
                    {
                        return Err(proto_err(
                            ErrorCode::Revoked,
                            "Workflow belongs to a different token or caller.",
                        )
                        .into());
                    }
                    let rem = existing
                        .expires_at
                        .saturating_duration_since(ws.now())
                        .as_secs()
                        .max(1);
                    return Ok(workflow_summary_json(
                        &existing.manifest.id,
                        rem,
                        &existing.receipts,
                    ));
                }
            }
            if ws.workflows.len() + ws.pending.len() >= MAX_WORKFLOWS
                || ws.pending.contains(&pending_key)
            {
                return Err(proto_err(
                    ErrorCode::Busy,
                    "Maximum active reviewed workflows reached.",
                )
                .into());
            }
            ws.pending.insert(pending_key.clone());
            PendingWorkflowGuard {
                state: Arc::clone(&self.state),
                key: pending_key,
            }
        };

        let is_enrollment = pending_workflow_draft.is_some();
        let has_cert = manifest.certificate_sha256.is_some();
        let (workflow_auto_approved, pending_cert_pin) = {
            let st = self.scoped.lock_state();
            let mut cert_ok = true;
            let mut pending_pin: Option<PendingPinCommit> = None;
            if let Some(ref cert_fp) = manifest.certificate_sha256 {
                let (pins, trusted, _first, _changed) = GrantStore::result_certificate_status(
                    &grant,
                    manifest.vault,
                    manifest.entry,
                    &curr_rev,
                    &origin_url,
                    cert_fp,
                );
                if !trusted {
                    let (auto_pins, _t2, auto_pin) = st.grants.result_certificate_auto_pin(
                        &st.workspace,
                        &grant,
                        manifest.vault,
                        manifest.entry,
                        &curr_rev,
                        &origin_url,
                        cert_fp,
                    );
                    cert_ok = auto_pin;
                    let expected = if auto_pins.is_empty() {
                        pins
                    } else {
                        auto_pins
                    };
                    // Defer GrantStore persistence strictly until a workflow step connects to the
                    // remote TLS peer and verifies that it presents this exact certificate.
                    pending_pin = Some(PendingPinCommit {
                        grant_id: grant.id,
                        generation: grant.generation,
                        vault_id: manifest.vault,
                        entry_id: manifest.entry,
                        revision: curr_rev.clone(),
                        origin: origin_url.clone(),
                        fingerprint: cert_fp.clone(),
                        expected,
                    });
                }
            }
            let steps_auto = manifest.steps.iter().all(|step| match step.kind {
                WorkflowStepKind::Write => true,
                WorkflowStepKind::Console => {
                    st.workspace
                        .scoped_auto_approval_enabled(ScopedAutoApprovalKey::GuestFirstUse)
                        && st
                            .workspace
                            .guest_auto_approval_enabled(GuestAutoApprovalKey::ConsoleOpen)
                }
                WorkflowStepKind::Guest => {
                    st.workspace
                        .scoped_auto_approval_enabled(ScopedAutoApprovalKey::GuestFirstUse)
                        && st
                            .workspace
                            .guest_auto_approval_enabled(GuestAutoApprovalKey::GuestRun)
                }
            });
            let base_auto = cert_ok
                && !st.workspace.requires_review(ReviewActionKey::UseHttps)
                && !st.workspace.requires_review(ReviewActionKey::ReadResults)
                && st
                    .workspace
                    .scoped_auto_approval_enabled(ScopedAutoApprovalKey::Workflow)
                && steps_auto;
            let auto_ok = if !is_enrollment && grant.workflow.is_none() {
                let has_standing_write = grant.scope.iter().any(|s| {
                    row_matches_base(s)
                        && s.use_revision.as_deref() == Some(curr_rev.as_str())
                        && s.uses.contains(&CredentialUse::Https)
                });
                let expanded_scoped = st
                    .workspace
                    .token_auto_approval_enabled("auto_approve_expanded_scoped_actions");
                (has_standing_write || expanded_scoped) && base_auto
            } else {
                !st.workspace.paused
                    && !resume_access
                    && st
                        .workspace
                        .token_auto_approval_enabled("auto_approve_tokens")
                    && st
                        .workspace
                        .token_auto_approval_enabled("auto_approve_token_credential_uses")
                    && base_auto
            };
            (auto_ok, pending_pin)
        };

        if !workflow_auto_approved {
            self.scoped
                .request_owner_approval(
                    ctx,
                    &grant,
                    attribution,
                    "Review workflow".to_owned(),
                    manifest
                        .steps
                        .iter()
                        .map(|s| format!("{}: {:?}", s.name, s.kind))
                        .collect(),
                    Some(origin_url.clone()),
                    |t| {
                        t.workflow_review = true;
                        t.workflow_enrollment = is_enrollment;
                        t.resume_access = resume_access;
                        t.trusts_certificate = has_cert;
                    },
                )
                .await?;
        }

        let tok_str = uuid_str(grant.id);
        let wf_id_str = uuid_str(manifest.id);
        {
            let mut st = self.scoped.lock_state();
            if st.workspace.session(manifest.vault).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            if st
                .workspace
                .credential_revision(manifest.vault, manifest.entry)
                .as_deref()
                != Some(curr_rev.as_str())
            {
                return Err(proto_err(
                    ErrorCode::Revoked,
                    "Entry credentials changed during workflow review.",
                )
                .into());
            }
            if let Some(draft) = pending_workflow_draft {
                st.grants.issue_workflow(draft)?;
                if resume_access {
                    st.workspace.pause(false, false)?;
                }
            } else if st.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            match st.activity.claim_workflow(&tok_str, &wf_id_str, &digest)? {
                ClaimOutcome::Claimed => {}
                ClaimOutcome::Rejected(code) => return Err(proto_err(code, "").into()),
            }
            let event_id = st.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "Approve workflow",
                destination: Some(&origin_url),
                vault_id: Some(&uuid_str(manifest.vault)),
                entry: Some(&uuid_str(manifest.entry)),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                workflow_id: Some(&wf_id_str),
                ..Default::default()
            })?;
            st.activity.authorize(
                event_id,
                if workflow_auto_approved {
                    "Auto approved scoped workflow"
                } else if is_enrollment {
                    "Owner approved workflow-only token"
                } else {
                    "Approved"
                },
            )?;
            st.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Approved",
                    ..Default::default()
                },
            )?;
        }

        let receipts: BTreeMap<String, Uuid> = manifest
            .steps
            .iter()
            .filter(|s| s.kind != WorkflowStepKind::Console)
            .map(|s| {
                (
                    s.name.clone(),
                    WorkflowManifest::receipt_id(manifest.id, &s.name),
                )
            })
            .collect();

        let expires_secs = (ttl_minutes as u64) * 60;
        {
            let mut ws = self.state.lock();
            let now = ws.now();
            ws.workflows.insert(
                (grant.id, manifest.id),
                WorkflowRecord {
                    manifest,
                    digest,
                    token_id: grant.id,
                    generation: grant.generation,
                    credential_revision: curr_rev,
                    uid: ctx.caller.uid,
                    os_sid: ctx.caller.os_sid.clone(),
                    origin: origin_url,
                    pending_cert_pin,
                    receipts: receipts.clone(),
                    completed: HashSet::new(),
                    captures: HashMap::new(),
                    expires_at: now + Duration::from_secs(expires_secs),
                },
            );
        }

        Ok(workflow_summary_json(&wf_id_str, expires_secs, &receipts))
    }

    fn status_workflow(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        wf_id: Uuid,
    ) -> BrokerResult<Value> {
        let (rec_snapshot, rem) = {
            let mut ws = self.state.lock();
            ws.prune();
            let Some(rec) = ws.workflows.get(&(grant.id, wf_id)) else {
                return Err(proto_err(
                    ErrorCode::WorkflowUnavailable,
                    "Workflow is missing or expired.",
                )
                .into());
            };
            if rec.token_id != grant.id
                || rec.generation != grant.generation
                || rec.uid != caller.uid
                || rec.os_sid != caller.os_sid
            {
                return Err(proto_err(ErrorCode::Revoked, "Workflow access was revoked.").into());
            }
            let rem = rec
                .expires_at
                .saturating_duration_since(ws.now())
                .as_secs()
                .max(1);
            (rec.clone(), rem)
        };
        {
            let st = self.scoped.lock_state();
            if st.workspace.session(rec_snapshot.manifest.vault).is_none()
                || st
                    .workspace
                    .credential_revision(rec_snapshot.manifest.vault, rec_snapshot.manifest.entry)
                    .as_deref()
                    != Some(rec_snapshot.credential_revision.as_str())
            {
                return Err(proto_err(
                    ErrorCode::WorkflowUnavailable,
                    "Workflow is unavailable because vault state or credentials changed.",
                )
                .into());
            }
        }
        Ok(workflow_summary_json(
            &uuid_str(rec_snapshot.manifest.id),
            rem,
            &rec_snapshot.receipts,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_step(
        &self,
        grant: Grant,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        wf_id: Uuid,
        step_name: &str,
        raw_req: &Value,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let (rec_snapshot, step) = {
            let mut ws = self.state.lock();
            ws.prune();
            let Some(rec) = ws.workflows.get(&(grant.id, wf_id)) else {
                return Err(proto_err(
                    ErrorCode::WorkflowUnavailable,
                    "Workflow is missing or expired.",
                )
                .into());
            };
            if rec.token_id != grant.id
                || rec.generation != grant.generation
                || rec.uid != ctx.caller.uid
                || rec.os_sid != ctx.caller.os_sid
            {
                return Err(proto_err(ErrorCode::Revoked, "Workflow access was revoked.").into());
            }
            let Some(idx) = rec.manifest.steps.iter().position(|s| s.name == step_name) else {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Unknown workflow step: {step_name}."),
                )
                .into());
            };
            if rec.completed.contains(step_name) {
                return Err(proto_err(
                    ErrorCode::ReceiptExists,
                    format!("Workflow step '{step_name}' has already completed."),
                )
                .into());
            }
            // Independent steps may execute in any order; declared {step}/$from capture
            // dependencies are enforced during resolve_step_bindings/substitute_text_captures.
            (rec.clone(), rec.manifest.steps[idx].clone())
        };

        {
            let st = self.scoped.lock_state();
            if st.workspace.session(rec_snapshot.manifest.vault).is_none()
                || st
                    .workspace
                    .credential_revision(rec_snapshot.manifest.vault, rec_snapshot.manifest.entry)
                    .as_deref()
                    != Some(rec_snapshot.credential_revision.as_str())
            {
                return Err(proto_err(
                    ErrorCode::WorkflowUnavailable,
                    "Workflow is unavailable because vault state or credentials changed.",
                )
                .into());
            }
        }

        let resolved_request = resolve_step_bindings(&step.request, &rec_snapshot.captures)?;
        let resolved_cmd = match step.command.as_deref() {
            Some(cmd) => Some(substitute_text_captures(cmd, &rec_snapshot.captures)?),
            None => None,
        };

        let vault_id = rec_snapshot.manifest.vault;
        let entry_id = rec_snapshot.manifest.entry;
        let grant_id = grant.id;

        match step.kind {
            WorkflowStepKind::Console => {
                let mut console_desc = resolved_request;
                if let Some(obj) = console_desc.as_object_mut() {
                    obj.entry("origin".to_owned())
                        .or_insert_with(|| Value::String(rec_snapshot.origin.clone()));
                    if let Some(ref cert) = rec_snapshot.manifest.certificate_sha256 {
                        obj.entry("certificate_sha256".to_owned())
                            .or_insert_with(|| Value::String(cert.clone()));
                    }
                    if let Some(ref login) = rec_snapshot.manifest.login {
                        obj.entry("login".to_owned())
                            .or_insert_with(|| serde_json::to_value(login).unwrap_or(Value::Null));
                    }
                }
                let res = self
                    .console
                    .open_console(
                        grant,
                        vault_id,
                        entry_id,
                        console_desc,
                        raw_req,
                        None,
                        true,
                        ctx,
                        attribution,
                        secrets_out,
                    )
                    .await?;
                self.mark_step_done(grant_id, wf_id, step_name, None);
                Ok(res)
            }
            WorkflowStepKind::Guest => {
                let receipt_id = *rec_snapshot.receipts.get(step_name).ok_or_else(|| {
                    proto_err(ErrorCode::WorkflowUnavailable, "Missing step receipt.")
                })?;
                let cmd = resolved_cmd.ok_or_else(|| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        "Guest workflow step missing command.",
                    )
                })?;
                let mut guest_desc = resolved_request;
                if let Some(obj) = guest_desc.as_object_mut() {
                    obj.entry("origin".to_owned())
                        .or_insert_with(|| Value::String(rec_snapshot.origin.clone()));
                    if let Some(ref cert) = rec_snapshot.manifest.certificate_sha256 {
                        obj.entry("certificate_sha256".to_owned())
                            .or_insert_with(|| Value::String(cert.clone()));
                    }
                    if let Some(ref login) = rec_snapshot.manifest.login {
                        obj.entry("login".to_owned())
                            .or_insert_with(|| serde_json::to_value(login).unwrap_or(Value::Null));
                    }
                }
                let res = self
                    .guest
                    .run_guest(
                        grant,
                        vault_id,
                        entry_id,
                        receipt_id,
                        guest_desc,
                        raw_req,
                        cmd,
                        None,
                        true,
                        ctx,
                        attribution,
                        secrets_out,
                    )
                    .await?;
                self.mark_step_done(grant_id, wf_id, step_name, None);
                Ok(res)
            }
            WorkflowStepKind::Write => {
                let mut step_descriptor = Map::new();
                step_descriptor
                    .insert("type".to_owned(), Value::String("https_results".to_owned()));
                step_descriptor.insert(
                    "origin".to_owned(),
                    Value::String(rec_snapshot.origin.clone()),
                );
                if let Some(ref cert) = rec_snapshot.manifest.certificate_sha256 {
                    step_descriptor
                        .insert("certificate_sha256".to_owned(), Value::String(cert.clone()));
                }
                if let Some(ref login) = rec_snapshot.manifest.login {
                    step_descriptor.insert(
                        "login".to_owned(),
                        serde_json::to_value(login).unwrap_or(Value::Null),
                    );
                }
                step_descriptor.insert("request".to_owned(), resolved_request);
                let result_proj =
                    step.result
                        .clone()
                        .unwrap_or(keeper_core::usage::ResultProjection {
                            path: String::new(),
                            columns: Some(vec!["id".to_owned()]),
                            scalar: None,
                            headers: None,
                        });
                step_descriptor.insert(
                    "result".to_owned(),
                    serde_json::to_value(&result_proj).unwrap_or_else(|_| json!({"path": ""})),
                );
                step_descriptor.insert("approve_write_once".to_owned(), Value::Bool(true));
                let desc_val = Value::Object(step_descriptor);
                let receipt_id = *rec_snapshot.receipts.get(step_name).ok_or_else(|| {
                    proto_err(ErrorCode::WorkflowUnavailable, "Missing step receipt.")
                })?;
                self.execute_write_step(
                    grant,
                    ctx,
                    attribution,
                    &rec_snapshot,
                    &step,
                    receipt_id,
                    desc_val,
                    raw_req,
                    secrets_out,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_write_step(
        &self,
        grant: Grant,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        rec: &WorkflowRecord,
        step: &WorkflowStep,
        receipt_id: Uuid,
        descriptor: Value,
        raw_req: &Value,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let tok_str = uuid_str(grant.id);
        let rec_str = uuid_str(receipt_id);
        let vid_str = uuid_str(rec.manifest.vault);
        let eid_str = uuid_str(rec.manifest.entry);
        let wf_id_str = uuid_str(rec.manifest.id);

        let curr_rev = {
            let st = self.scoped.lock_state();
            if st.workspace.session(rec.manifest.vault).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            let rev = st
                .workspace
                .credential_revision(rec.manifest.vault, rec.manifest.entry)
                .unwrap_or_default();
            if rev != rec.credential_revision {
                return Err(proto_err(
                    ErrorCode::WorkflowUnavailable,
                    "Workflow is unavailable because entry credentials changed.",
                )
                .into());
            }
            rev
        };

        let digest = sha256_hex(canonical_json_ascii(&descriptor)?.as_bytes());
        let event_id = {
            let st = self.scoped.lock_state();
            match st.activity.claim_write(
                &tok_str,
                &rec_str,
                grant.generation,
                &vid_str,
                &eid_str,
                &curr_rev,
                &digest,
                None,
            )? {
                ClaimOutcome::Claimed => {}
                ClaimOutcome::Rejected(code) => return Err(proto_err(code, "").into()),
            }
            let id = st.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "Workflow write step",
                destination: Some(&rec.origin),
                entry: Some(&eid_str),
                vault_id: Some(&vid_str),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                workflow_id: Some(&wf_id_str),
                workflow_step: Some(&step.name),
                ..Default::default()
            })?;
            st.activity.authorize(id, "Approved")?;
            id
        };

        let allow_username = grant.scope.iter().any(|s| {
            s.vault == rec.manifest.vault && s.entry == Some(rec.manifest.entry) && s.username
        });
        let mut pinned_certificates: Vec<(String, String)> = grant
            .scope
            .iter()
            .filter(|s| {
                s.vault == rec.manifest.vault
                    && s.entry == Some(rec.manifest.entry)
                    && s.use_revision.as_deref() == Some(curr_rev.as_str())
            })
            .flat_map(|s| s.result_certificates.iter())
            .filter(|(orig, _)| orig == &rec.origin)
            .cloned()
            .collect();
        if let Some(ref p) = rec.manifest.certificate_sha256 {
            replace_origin_pin(&mut pinned_certificates, &rec.origin, p);
        }

        let fail_pending = |detail: &str| {
            let st = self.scoped.lock_state();
            let _ = st
                .activity
                .advance_write(&tok_str, &rec_str, "pending", "not_sent", None, None);
            let _ = st.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Failed",
                    detail: Some(detail),
                    ..Default::default()
                },
            );
        };

        let secret = match self
            .scoped
            .load_secret_material(rec.manifest.vault, rec.manifest.entry, false, secrets_out)
            .await
        {
            Ok(secret) => secret,
            Err(err) => {
                fail_pending("Secret material unavailable before workflow write dispatch.");
                return Err(err);
            }
        };
        if let Err(err) = self
            .scoped
            .check_params_against_secrets(raw_req, secrets_out)
        {
            fail_pending("Workflow write parameters contained protected credential material.");
            return Err(err);
        }
        if !allow_username && !secret.username.is_empty() {
            secrets_out.push(Zeroizing::new(secret.username.clone()));
        }
        // Atomically re-verify live grant, live vault session, and credential revision AND
        // transition the one-time write receipt from `pending` -> `dispatching` right before
        // the HTTPS call. Any pre-dispatch rejection transitions `pending` -> `not_sent`
        // (matching Linux `scoped_broker.py:792`) so receipts are never stranded.
        {
            let st = self.scoped.lock_state();
            let now = keeper_policy::now_unix_secs();
            let grant_live = st.grants.get(grant.id).is_some_and(|live| {
                live.generation == grant.generation && GrantStore::is_active(Some(live), now)
            });
            if !grant_live
                || st.workspace.session(rec.manifest.vault).is_none()
                || st
                    .workspace
                    .credential_revision(rec.manifest.vault, rec.manifest.entry)
                    .as_deref()
                    != Some(rec.credential_revision.as_str())
            {
                let _ = st
                    .activity
                    .advance_write(&tok_str, &rec_str, "pending", "not_sent", None, None);
                let _ = st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(
                            "Workflow grant, vault state, or credentials changed before dispatch.",
                        ),
                        ..Default::default()
                    },
                );
                return Err(proto_err(
                    ErrorCode::WorkflowUnavailable,
                    "Workflow is unavailable because vault state or credentials changed.",
                )
                .into());
            }
            st.activity
                .advance_write(&tok_str, &rec_str, "pending", "dispatching", None, None)?;
            st.activity.dispatched(event_id)?;
        }
        let resp = self
            .scoped
            .transport_backend()
            .https_results(HttpsResultRequest {
                origin: rec.origin.clone(),
                certificate_sha256: rec.manifest.certificate_sha256.clone(),
                pinned_certificates,
                descriptor,
                upload: None,
                session_cache_key: Some(tok_str.clone()),
                vault_id: Some(vid_str.clone()),
                entry_id: Some(eid_str.clone()),
                use_revision: Some(curr_rev.clone()),
                allow_username,
                secret,
            })
            .await;

        let borrowed: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        match resp {
            Ok(res) if (200..300).contains(&res.status) => {
                // Persist workflow TLS certificate pin ONLY AFTER a step connects and verifies it.
                if rec.pending_cert_pin.is_some() {
                    self.scoped.commit_verified_tls_pin(
                        rec.pending_cert_pin.as_ref(),
                        res.certificate_fingerprint.as_deref(),
                    );
                    if let Some(stored) = self
                        .state
                        .lock()
                        .workflows
                        .get_mut(&(rec.token_id, rec.manifest.id))
                    {
                        stored.pending_cert_pin = None;
                    }
                }
                let mut captured_for_step: Option<CaptureValue> = None;
                if step.capture_id {
                    let cap = match extract_capture_value(&res.payload) {
                        Ok(cap) => cap,
                        Err(err) => {
                            let st = self.scoped.lock_state();
                            let _ = st.activity.advance_write(
                                &tok_str,
                                &rec_str,
                                "dispatching",
                                "uncertain",
                                Some(res.status as i64),
                                None,
                            );
                            let _ = st.activity.finish(
                                event_id,
                                FinishActivity {
                                    outcome: "Failed",
                                    status: Some(res.status as i64),
                                    detail: Some(
                                        "Workflow write succeeded but capture extraction failed.",
                                    ),
                                    ..Default::default()
                                },
                            );
                            return Err(err);
                        }
                    };
                    if let Some(ref expected) = step.expected_id {
                        if expected != &cap {
                            let st = self.scoped.lock_state();
                            let _ = st.activity.advance_write(
                                &tok_str,
                                &rec_str,
                                "dispatching",
                                "failed",
                                Some(res.status as i64),
                                None,
                            );
                            let _ = st.activity.finish(
                                event_id,
                                FinishActivity {
                                    outcome: "Failed",
                                    status: Some(res.status as i64),
                                    detail: Some(
                                        "Captured step identifier mismatched expected_id.",
                                    ),
                                    ..Default::default()
                                },
                            );
                            return Err(proto_err(
                                ErrorCode::InvalidResponse,
                                "Captured workflow ID did not match expected_id.",
                            )
                            .into());
                        }
                    }
                    captured_for_step = Some(cap);
                }

                let cap_json = captured_for_step.as_ref().map(|c| match c {
                    CaptureValue::Int(n) => Value::Number((*n).into()),
                    CaptureValue::Text(s) => Value::String(s.clone()),
                });
                let is_ack = res.payload.get("acknowledged").and_then(Value::as_bool) == Some(true);
                {
                    let st = self.scoped.lock_state();
                    st.activity.advance_write(
                        &tok_str,
                        &rec_str,
                        "dispatching",
                        if is_ack { "acknowledged" } else { "succeeded" },
                        Some(res.status as i64),
                        cap_json.as_ref(),
                    )?;
                    st.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: if is_ack { "Acknowledged" } else { "Succeeded" },
                            status: Some(res.status as i64),
                            ..Default::default()
                        },
                    )?;
                }

                self.mark_step_done(rec.token_id, rec.manifest.id, &step.name, captured_for_step);

                if is_ack {
                    Ok(json!({
                        "outcome": "acknowledged",
                        "http_status": res.status,
                    }))
                } else {
                    let data = res
                        .payload
                        .get("data")
                        .cloned()
                        .unwrap_or_else(|| Value::Array(Vec::new()));
                    Ok(json!({
                        "outcome": "succeeded",
                        "http_status": res.status,
                        "data": data,
                    }))
                }
            }
            Ok(res) => {
                let st = self.scoped.lock_state();
                let _ = st.activity.advance_write(
                    &tok_str,
                    &rec_str,
                    "dispatching",
                    "failed",
                    Some(res.status as i64),
                    None,
                );
                st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        status: Some(res.status as i64),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "failed",
                    "http_status": res.status,
                }))
            }
            Err(TransportError::HttpStatus { status, body }) => {
                let raw_detail = body
                    .filter(|b| !b.is_empty())
                    .unwrap_or_else(|| format!("HTTP request failed with status {status}."));
                let clean = scrub_detail(&raw_detail, &borrowed);
                let st = self.scoped.lock_state();
                let _ = st.activity.advance_write(
                    &tok_str,
                    &rec_str,
                    "dispatching",
                    "failed",
                    Some(status as i64),
                    None,
                );
                st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        status: Some(status as i64),
                        detail: Some(&clean),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "failed",
                    "http_status": status,
                    "error_detail": clean,
                }))
            }
            Err(err) => {
                let clean = scrub_detail(&err.to_string(), &borrowed);
                let st = self.scoped.lock_state();
                let _ = st.activity.advance_write(
                    &tok_str,
                    &rec_str,
                    "dispatching",
                    "uncertain",
                    None,
                    None,
                );
                st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Uncertain",
                        detail: Some(&clean),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "uncertain",
                    "error_detail": clean,
                }))
            }
        }
    }

    fn mark_step_done(
        &self,
        token_id: Uuid,
        wf_id: Uuid,
        step_name: &str,
        captured: Option<CaptureValue>,
    ) {
        let mut ws = self.state.lock();
        if let Some(rec) = ws.workflows.get_mut(&(token_id, wf_id)) {
            rec.completed.insert(step_name.to_owned());
            if let Some(cap) = captured {
                rec.captures.insert(step_name.to_owned(), cap);
            }
        }
    }
}

fn workflow_summary_json(
    wf_id: &impl std::fmt::Display,
    expires_in: u64,
    receipts: &BTreeMap<String, Uuid>,
) -> Value {
    let receipts_map: Map<String, Value> = receipts
        .iter()
        .map(|(name, id)| (name.clone(), Value::String(uuid_str(*id))))
        .collect();
    json!({
        "id": wf_id.to_string(),
        "expires_in": expires_in.clamp(1, 3600),
        "receipts": Value::Object(receipts_map),
    })
}

fn workflow_needs_https_body(manifest: &WorkflowManifest) -> bool {
    manifest.login.is_some()
        || manifest
            .steps
            .iter()
            .any(|s| value_uses_secret_template(&s.request))
}

fn resolve_step_bindings(
    value: &Value,
    captures: &HashMap<String, CaptureValue>,
) -> BrokerResult<Value> {
    match value {
        Value::String(s) => Ok(Value::String(substitute_text_captures(s, captures)?)),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(resolve_step_bindings(item, captures)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(src) = map.get("$from").and_then(Value::as_str) {
                    let cap = captures.get(src).ok_or_else(|| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            format!("Workflow capture '{src}' is unavailable."),
                        )
                    })?;
                    return Ok(match cap {
                        CaptureValue::Int(n) => Value::Number((*n).into()),
                        CaptureValue::Text(t) => Value::String(t.clone()),
                    });
                }
            }
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), resolve_step_bindings(v, captures)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn substitute_text_captures(
    raw: &str,
    captures: &HashMap<String, CaptureValue>,
) -> BrokerResult<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Malformed capture template brace.",
            )
            .into());
        };
        let key = &after[..end];
        let cap = captures.get(key).ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Missing captured value for '{key}'."),
            )
        })?;
        let piece = match cap {
            CaptureValue::Int(n) => n.to_string(),
            CaptureValue::Text(t) => {
                if !is_safe_captured_text(t) {
                    return Err(proto_err(
                        ErrorCode::InvalidResponse,
                        "Captured value contains unsafe characters.",
                    )
                    .into());
                }
                t.clone()
            }
        };
        out.push_str(&piece);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn is_safe_captured_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
}

fn extract_capture_value(payload: &Value) -> BrokerResult<CaptureValue> {
    let raw = payload
        .get("captured_id")
        .or_else(|| payload.get("captured_value"))
        .or_else(|| payload.get("id"))
        .or_else(|| {
            payload
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|row| row.get("id"))
        })
        .ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidResponse,
                "Workflow step required capture_id but response omitted captured ID.",
            )
        })?;

    let cap = if let Some(n) = raw.as_u64() {
        CaptureValue::Int(n)
    } else if let Some(s) = raw.as_str() {
        CaptureValue::Text(s.to_owned())
    } else {
        return Err(proto_err(
            ErrorCode::InvalidResponse,
            "Captured workflow identifier has invalid JSON type.",
        )
        .into());
    };
    if !cap.is_valid() {
        return Err(proto_err(
            ErrorCode::InvalidResponse,
            "Captured workflow identifier violates safety bounds.",
        )
        .into());
    }
    Ok(cap)
}
