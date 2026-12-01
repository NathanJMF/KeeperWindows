//! Guest execution coordinator (`guest_run`, `guest_status`, `guest_release`) with bounded
//! per-token/global active job tracking, reuse permits, SQLite write receipt coordination, and
//! secret-scrubbed status polling.

use keeper_core::contracts::GuestWorkflowDescriptor;
use keeper_core::json_guard::canonical_json_ascii;
use keeper_core::origin::Destination;
use keeper_core::protocol::{ErrorCode, CONSOLE_SECONDS, MAX_GUEST_REUSE_MINUTES};
use keeper_core::usage::{CaptureValue, CredentialUse};
use keeper_policy::{
    Attribution, BeginActivity, ClaimOutcome, FinishActivity, Grant, GrantStore,
    GuestAutoApprovalKey, ReviewActionKey, ScopedAutoApprovalKey,
};
use keeper_transports::contract::{HttpsResultRequest, SecretMaterial, TransportError};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{protocol_error_to_json, BrokerResult};
use crate::scoped::{
    replace_origin_pin, resolve_target_vault, usage_requests_https_body, BrokerRequestContext,
    CallerIdentity, PendingPinCommit, ScopedBroker,
};
use crate::util::{
    opt_u64_field, opt_uuid_field, proto_err, reject_unknown_keys, req_nonempty_str,
    req_uuid_field, scrub_detail, sha256_hex, uuid_str,
};

/// Maximum tracked guest jobs across the broker (`MAX_GUEST_JOBS = 32`).
pub const MAX_GUEST_JOBS: usize = 32;
/// Maximum tracked guest jobs per active token (`MAX_JOBS_PER_TOKEN = 8`).
pub const MAX_JOBS_PER_TOKEN: usize = 8;
/// Default guest job lifetime in seconds (`900s`).
pub const GUEST_JOB_SECONDS: u64 = CONSOLE_SECONDS;
/// Maximum cached guest reuse permits (`64`).
const MAX_GUEST_PERMITS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GuestPermitKey {
    token_id: Uuid,
    revocation_generation: u64,
    uid: i64,
    os_sid: Option<String>,
    vault_id: Uuid,
    entry_id: Uuid,
    origin: String,
}

#[derive(Debug, Clone)]
struct GuestPermit {
    expires_at: Instant,
    clock_offset: Duration,
}

#[derive(Debug, Clone)]
struct TrackedGuestJob {
    receipt_id: Uuid,
    token_id: Uuid,
    revocation_generation: u64,
    uid: i64,
    os_sid: Option<String>,
    vault_id: Uuid,
    entry_id: Uuid,
    origin: String,
    certificate_sha256: Option<String>,
    pinned_certificates: Vec<(String, String)>,
    workflow: GuestWorkflowDescriptor,
    remote_job_id: CaptureValue,
    expires_at: Instant,
    released: bool,
}

#[derive(Debug, Default)]
struct GuestState {
    jobs: HashMap<Uuid, TrackedGuestJob>,
    permits: HashMap<GuestPermitKey, GuestPermit>,
    clock_offset: Duration,
}

impl GuestState {
    fn now(&self) -> Instant {
        Instant::now() + self.clock_offset
    }

    fn prune(&mut self) {
        let now = self.now();
        self.jobs
            .retain(|_, job| !job.released && job.expires_at > now);
        self.permits
            .retain(|_, p| (p.expires_at + p.clock_offset) > now);
    }
}

/// Guest VM / host-agent remote command coordinator backed by [`ScopedBroker`].
#[derive(Clone)]
pub struct GuestAccess {
    scoped: ScopedBroker,
    state: Arc<Mutex<GuestState>>,
}

impl GuestAccess {
    /// Creates a [`GuestAccess`] coordinator sharing `scoped`'s policy, vault, and transport state.
    pub fn new(scoped: ScopedBroker) -> Self {
        Self {
            scoped,
            state: Arc::new(Mutex::new(GuestState::default())),
        }
    }

    /// Advances the internal guest job/permit clock for deterministic timeout tests.
    pub fn advance_clock(&self, delta: Duration) {
        self.state.lock().clock_offset += delta;
    }

    /// Dispatches `guest_run`, `guest_status`, or `guest_release` and returns serialized wire JSON.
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
            "guest_run" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "vault",
                        "entry",
                        "receipt",
                        "workflow",
                        "command",
                        "reuse_minutes",
                        "context",
                    ],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    true,
                )?;
                let explicit_vault = opt_uuid_field(env.obj, "vault")?;
                let vault_id = {
                    let st = self.scoped.lock_state();
                    resolve_target_vault(&st.workspace, &grant, explicit_vault)?
                };
                let entry_id = req_uuid_field(env.obj, "entry")?;
                let receipt_id = req_uuid_field(env.obj, "receipt")?;
                let command = req_nonempty_str(env.obj, "command")?.to_owned();
                let has_reuse = env.obj.contains_key("reuse_minutes");
                let reuse_minutes = match opt_u64_field(env.obj, "reuse_minutes")? {
                    Some(m) if m <= MAX_GUEST_REUSE_MINUTES => Some(m),
                    Some(_) => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "reuse_minutes exceeds maximum allowed guest reuse window.",
                        )
                        .into())
                    }
                    None => None,
                };
                let workflow_val = env.obj.get("workflow").cloned().ok_or_else(|| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        "workflow descriptor is required.",
                    )
                })?;
                self.run_guest(
                    grant,
                    vault_id,
                    entry_id,
                    receipt_id,
                    workflow_val,
                    req_val,
                    command,
                    if has_reuse {
                        Some(reuse_minutes.unwrap_or(0))
                    } else {
                        None
                    },
                    false,
                    ctx,
                    &env.attribution,
                    secrets_out,
                )
                .await
            }
            "guest_status" => {
                reject_unknown_keys(
                    env.obj,
                    &["version", "operation", "token", "receipt", "context"],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    true,
                )?;
                let receipt_id = req_uuid_field(env.obj, "receipt")?;
                self.guest_status(&grant, &ctx.caller, receipt_id, secrets_out)
                    .await
            }
            "guest_release" => {
                reject_unknown_keys(
                    env.obj,
                    &["version", "operation", "token", "receipt", "context"],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    false,
                )?;
                let receipt_id = req_uuid_field(env.obj, "receipt")?;
                self.guest_release(&grant, &ctx.caller, receipt_id).await
            }
            other => Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported guest operation: {other}."),
            )
            .into()),
        }
    }

    /// Executes a `guest_run` command (also callable by [`crate::workflow::WorkflowAccess`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn run_guest(
        &self,
        grant: Grant,
        vault_id: Uuid,
        entry_id: Uuid,
        receipt_id: Uuid,
        workflow_val: Value,
        raw_req: &Value,
        command: String,
        reuse_minutes: Option<u64>,
        approved_step: bool,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let parsed: GuestWorkflowDescriptor = serde_json::from_value(workflow_val.clone())
            .map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid guest workflow descriptor: {e}"),
                )
            })?;
        let validated = parsed
            .validate()
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        validated
            .validate_command(&command)
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        let submit_usage = validated
            .build_submit_usage(&command)
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        submit_usage.validate()?;
        let submit_desc_val = serde_json::to_value(&submit_usage).map_err(|_| {
            proto_err(
                ErrorCode::InvalidRequest,
                "Invalid guest submit descriptor.",
            )
        })?;
        let origin_url = Destination::parse_https_origin(&validated.origin)?.url();
        let requested_pin = validated.certificate_sha256.clone();

        // Enforce active capacity bounds before claiming receipt/secrets.
        {
            let mut gs = self.state.lock();
            gs.prune();
            if gs.jobs.len() >= MAX_GUEST_JOBS {
                return Err(
                    proto_err(ErrorCode::Busy, "Maximum active guest jobs reached.").into(),
                );
            }
            let per_token = gs
                .jobs
                .values()
                .filter(|j| j.token_id == grant.id && !j.released)
                .count();
            if per_token >= MAX_JOBS_PER_TOKEN {
                return Err(proto_err(
                    ErrorCode::Busy,
                    "Maximum concurrent guest jobs for this token reached.",
                )
                .into());
            }
        }

        // Check scope authorization, credential revision, and TLS pin state.
        let needs_https_body = usage_requests_https_body(&submit_usage, false);
        let (
            reg_name,
            current_rev,
            pinned_certs,
            prompt_cert,
            pending_pin,
            guest_reuse_enabled,
            guest_first_auto,
        ) = {
            let st = self.scoped.lock_state();
            if st.workspace.session(vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            let Some(reg) = st.workspace.registry.get(vault_id) else {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is unavailable.").into());
            };
            let reg_name = reg.name.clone();
            let rev = st.workspace.credential_revision(vault_id, entry_id);

            let allowed = grant.scope.iter().any(|s| {
                s.vault == vault_id
                    && s.entry == Some(entry_id)
                    && s.uses.contains(&CredentialUse::HttpsResults)
                    && (!needs_https_body || s.uses.contains(&CredentialUse::HttpsBody))
                    && s.origins.iter().any(|o| o == &origin_url)
            });
            if !allowed {
                return Err(proto_err(
                    ErrorCode::Ineligible,
                    "Token does not approve guest https_results access for this entry/origin.",
                )
                .into());
            }
            if let Some(ref curr_rev) = rev {
                let rev_ok = grant.scope.iter().any(|s| {
                    s.vault == vault_id
                        && s.entry == Some(entry_id)
                        && s.uses.contains(&CredentialUse::HttpsResults)
                        && (!needs_https_body || s.uses.contains(&CredentialUse::HttpsBody))
                        && s.origins.iter().any(|o| o == &origin_url)
                        && s.use_revision.as_deref() == Some(curr_rev.as_str())
                });
                if !rev_ok {
                    return Err(proto_err(
                        ErrorCode::CredentialChanged,
                        "Entry credentials changed since approval.",
                    )
                    .into());
                }
            }

            let mut pins_vec = Vec::new();
            let mut need_cert_prompt: Option<(String, bool)> = None;
            let mut pending: Option<PendingPinCommit> = None;
            if let Some(ref fp) = requested_pin {
                let curr_rev_str = rev.as_deref().unwrap_or("");
                let (pins, trusted, _first, changed) = GrantStore::result_certificate_status(
                    &grant,
                    vault_id,
                    entry_id,
                    curr_rev_str,
                    &origin_url,
                    fp,
                );
                pins_vec = pins
                    .iter()
                    .flatten()
                    .map(|p| (origin_url.clone(), p.clone()))
                    .collect();
                if !trusted {
                    let (auto_pins, _t, auto_ok) = st.grants.result_certificate_auto_pin(
                        &st.workspace,
                        &grant,
                        vault_id,
                        entry_id,
                        curr_rev_str,
                        &origin_url,
                        fp,
                    );
                    let expected = if auto_pins.is_empty() {
                        pins
                    } else {
                        auto_pins
                    };
                    replace_origin_pin(&mut pins_vec, &origin_url, fp);
                    pending = Some(PendingPinCommit {
                        grant_id: grant.id,
                        generation: grant.generation,
                        vault_id,
                        entry_id,
                        revision: curr_rev_str.to_owned(),
                        origin: origin_url.clone(),
                        fingerprint: fp.clone(),
                        expected,
                    });
                    if !(auto_ok || approved_step) {
                        need_cert_prompt = Some((fp.clone(), changed));
                    }
                }
            }

            let reuse_enabled = st
                .workspace
                .guest_auto_approval_enabled(GuestAutoApprovalKey::GuestRun);
            let first_auto = reuse_enabled
                && need_cert_prompt.is_none()
                && !st.workspace.requires_review(ReviewActionKey::UseHttps)
                && !st.workspace.requires_review(ReviewActionKey::ReadResults)
                && st
                    .workspace
                    .scoped_auto_approval_enabled(ScopedAutoApprovalKey::GuestFirstUse);
            (
                reg_name,
                rev,
                pins_vec,
                need_cert_prompt,
                pending,
                reuse_enabled,
                first_auto,
            )
        };

        if let Some((fp, is_repin)) = prompt_cert {
            let (title, summary) = if is_repin {
                (
                    "Replace trusted certificate".to_owned(),
                    format!("Replace trusted TLS certificate with {fp} for {origin_url}"),
                )
            } else {
                (
                    "Trust certificate".to_owned(),
                    format!("Trust TLS certificate {fp} for {origin_url}"),
                )
            };
            self.scoped
                .request_owner_approval(
                    ctx,
                    &grant,
                    attribution,
                    title,
                    vec![summary],
                    Some(origin_url.clone()),
                    |t| t.trusts_certificate = true,
                )
                .await?;
        }

        // Claim write receipt in SQLite BEFORE dispatching.
        let tok_str = uuid_str(grant.id);
        let rec_str = uuid_str(receipt_id);
        let vid_str = uuid_str(vault_id);
        let eid_str = uuid_str(entry_id);
        let digest = {
            let body = json!({
                "vault": vid_str,
                "entry": eid_str,
                "command": command,
                "workflow": workflow_val,
            });
            sha256_hex(canonical_json_ascii(&body)?.as_bytes())
        };
        {
            let st = self.scoped.lock_state();
            match st.activity.claim_write(
                &tok_str,
                &rec_str,
                grant.generation,
                &vid_str,
                &eid_str,
                current_rev.as_deref().unwrap_or(""),
                &digest,
                None,
            )? {
                ClaimOutcome::Claimed => {}
                ClaimOutcome::Rejected(code) => return Err(proto_err(code, "").into()),
            }
        }

        let event_id = {
            let st = self.scoped.lock_state();
            st.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "Guest command",
                destination: Some(&origin_url),
                entry: Some(&eid_str),
                vault: Some(&reg_name),
                vault_id: Some(&vid_str),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                ..Default::default()
            })?
        };

        // Check cached reuse permit (bound to revocation_generation) or prompt owner.
        let permit_key = GuestPermitKey {
            token_id: grant.id,
            revocation_generation: grant.revocation_generation,
            uid: ctx.caller.uid,
            os_sid: ctx.caller.os_sid.clone(),
            vault_id,
            entry_id,
            origin: origin_url.clone(),
        };
        let mut reuse_expires_in: Option<i64> = if guest_reuse_enabled {
            let mut gs = self.state.lock();
            gs.prune();
            let now = gs.now();
            gs.permits.get(&permit_key).map(|p| {
                ((p.expires_at + p.clock_offset).saturating_duration_since(now)).as_secs() as i64
            })
        } else {
            None
        };

        let needs_prompt = !approved_step && !guest_first_auto && reuse_expires_in.is_none();
        if needs_prompt {
            let req_mins = if guest_reuse_enabled {
                reuse_minutes.unwrap_or(0) as u32
            } else {
                0
            };
            let approval_res = self
                .scoped
                .request_owner_approval(
                    ctx,
                    &grant,
                    attribution,
                    "Run guest command".to_owned(),
                    vec![format!("Guest command on {origin_url}: {command}")],
                    Some(origin_url.clone()),
                    |t| {
                        t.guest_command = true;
                        t.write_once = true;
                        t.reuse_minutes = req_mins;
                    },
                )
                .await;
            if let Err(err) = approval_res {
                let err_detail = err.to_string();
                let st = self.scoped.lock_state();
                let _ = st
                    .activity
                    .advance_write(&tok_str, &rec_str, "pending", "not_sent", None, None);
                let _ = st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Declined",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
            if guest_reuse_enabled {
                if let Some(mins) = reuse_minutes {
                    let ttl_secs = (mins * 60) as i64;
                    let mut gs = self.state.lock();
                    if mins > 0 && gs.permits.len() < MAX_GUEST_PERMITS {
                        let now = gs.now();
                        gs.permits.insert(
                            permit_key,
                            GuestPermit {
                                expires_at: now + Duration::from_secs(mins * 60),
                                clock_offset: Duration::ZERO,
                            },
                        );
                    }
                    reuse_expires_in = Some(ttl_secs);
                }
            }
        } else if guest_reuse_enabled && reuse_minutes.is_some() && reuse_expires_in.is_none() {
            reuse_expires_in = Some((reuse_minutes.unwrap_or(0) * 60) as i64);
        }

        {
            let st = self.scoped.lock_state();
            st.activity.authorize(event_id, "Approved")?;
            st.activity
                .advance_write(&tok_str, &rec_str, "pending", "dispatching", None, None)?;
            st.activity.dispatched(event_id)?;
        }

        let allow_username = grant
            .scope
            .iter()
            .any(|s| s.vault == vault_id && s.entry == Some(entry_id) && s.username);

        let secret: SecretMaterial = self
            .scoped
            .load_secret_material(vault_id, entry_id, false, secrets_out)
            .await?;
        self.scoped
            .check_params_against_secrets(raw_req, secrets_out)?;
        if !allow_username && !secret.username.is_empty() {
            secrets_out.push(Zeroizing::new(secret.username.clone()));
        }

        let resp = self
            .scoped
            .transport_backend()
            .https_results(HttpsResultRequest {
                origin: origin_url.clone(),
                certificate_sha256: requested_pin.clone(),
                pinned_certificates: pinned_certs.clone(),
                descriptor: submit_desc_val,
                upload: None,
                session_cache_key: Some(tok_str.clone()),
                vault_id: Some(vid_str.clone()),
                entry_id: Some(eid_str.clone()),
                use_revision: current_rev.clone(),
                allow_username,
                secret,
            })
            .await;

        let borrowed: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        match resp {
            Ok(res) if (200..300).contains(&res.status) => {
                // Persist TLS pin ONLY AFTER the remote peer connected and verified it.
                self.scoped.commit_verified_tls_pin(
                    pending_pin.as_ref(),
                    res.certificate_fingerprint.as_deref(),
                );
                let remote_job_id = extract_guest_job_id(&res.payload)?;
                GuestWorkflowDescriptor::validate_job_id(&remote_job_id)
                    .map_err(|e| proto_err(ErrorCode::InvalidResponse, e.to_string()))?;
                let cap_json = match &remote_job_id {
                    CaptureValue::Int(n) => Value::Number((*n).into()),
                    CaptureValue::Text(s) => Value::String(s.clone()),
                };
                {
                    let st = self.scoped.lock_state();
                    st.activity.advance_write(
                        &tok_str,
                        &rec_str,
                        "dispatching",
                        "succeeded",
                        Some(res.status as i64),
                        Some(&cap_json),
                    )?;
                    st.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: "Succeeded",
                            status: Some(res.status as i64),
                            ..Default::default()
                        },
                    )?;
                }
                {
                    let mut gs = self.state.lock();
                    let now = gs.now();
                    gs.jobs.insert(
                        receipt_id,
                        TrackedGuestJob {
                            receipt_id,
                            token_id: grant.id,
                            revocation_generation: grant.revocation_generation,
                            uid: ctx.caller.uid,
                            os_sid: ctx.caller.os_sid.clone(),
                            vault_id,
                            entry_id,
                            origin: origin_url,
                            certificate_sha256: requested_pin,
                            pinned_certificates: pinned_certs,
                            workflow: validated,
                            remote_job_id,
                            expires_at: now + Duration::from_secs(GUEST_JOB_SECONDS),
                            released: false,
                        },
                    );
                }
                let mut map = Map::new();
                map.insert("id".to_owned(), Value::String(rec_str));
                map.insert("outcome".to_owned(), Value::String("succeeded".to_owned()));
                map.insert("http_status".to_owned(), Value::Number(res.status.into()));
                if reuse_minutes.is_some() {
                    map.insert(
                        "reuse_expires_in".to_owned(),
                        Value::Number(reuse_expires_in.unwrap_or(0).into()),
                    );
                }
                Ok(Value::Object(map))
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
                let mut map = Map::new();
                map.insert("id".to_owned(), Value::String(rec_str));
                map.insert("outcome".to_owned(), Value::String("failed".to_owned()));
                map.insert("http_status".to_owned(), Value::Number(res.status.into()));
                if reuse_minutes.is_some() {
                    map.insert(
                        "reuse_expires_in".to_owned(),
                        Value::Number(reuse_expires_in.unwrap_or(0).into()),
                    );
                }
                Ok(Value::Object(map))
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
                let mut map = Map::new();
                map.insert("id".to_owned(), Value::String(rec_str));
                map.insert("outcome".to_owned(), Value::String("failed".to_owned()));
                map.insert("http_status".to_owned(), Value::Number(status.into()));
                map.insert("error_detail".to_owned(), Value::String(clean));
                if reuse_minutes.is_some() {
                    map.insert(
                        "reuse_expires_in".to_owned(),
                        Value::Number(reuse_expires_in.unwrap_or(0).into()),
                    );
                }
                Ok(Value::Object(map))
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
                let mut map = Map::new();
                map.insert("id".to_owned(), Value::String(rec_str));
                map.insert("outcome".to_owned(), Value::String("uncertain".to_owned()));
                map.insert("error_detail".to_owned(), Value::String(clean));
                if reuse_minutes.is_some() {
                    map.insert(
                        "reuse_expires_in".to_owned(),
                        Value::Number(reuse_expires_in.unwrap_or(0).into()),
                    );
                }
                Ok(Value::Object(map))
            }
        }
    }

    async fn guest_status(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        receipt_id: Uuid,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let job = {
            let mut gs = self.state.lock();
            gs.prune();
            gs.jobs.get(&receipt_id).cloned()
        };
        let Some(job) = job else {
            return Err(proto_err(
                ErrorCode::GuestJobUnavailable,
                "Guest job is missing, expired, or released.",
            )
            .into());
        };
        if job.token_id != grant.id
            || job.revocation_generation != grant.revocation_generation
            || job.uid != caller.uid
            || job.os_sid != caller.os_sid
        {
            return Err(proto_err(ErrorCode::Revoked, "Guest job access was revoked.").into());
        }
        let poll_rev = {
            let st = self.scoped.lock_state();
            if st.workspace.session(job.vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            st.workspace.credential_revision(job.vault_id, job.entry_id)
        };

        // Always execute live poll.request with job_query bound to the captured remote_job_id.
        let poll_usage = job
            .workflow
            .build_poll_usage(&job.remote_job_id)
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        let poll_desc_val = serde_json::to_value(&poll_usage)
            .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid guest poll descriptor."))?;

        let allow_username = grant
            .scope
            .iter()
            .any(|s| s.vault == job.vault_id && s.entry == Some(job.entry_id) && s.username);
        let secret = self
            .scoped
            .load_secret_material(job.vault_id, job.entry_id, false, secrets_out)
            .await?;
        if !allow_username && !secret.username.is_empty() {
            secrets_out.push(Zeroizing::new(secret.username.clone()));
        }
        let resp = self
            .scoped
            .transport_backend()
            .https_results(HttpsResultRequest {
                origin: job.origin.clone(),
                certificate_sha256: job.certificate_sha256.clone(),
                pinned_certificates: job.pinned_certificates.clone(),
                descriptor: poll_desc_val,
                upload: None,
                session_cache_key: Some(uuid_str(grant.id)),
                vault_id: Some(uuid_str(job.vault_id)),
                entry_id: Some(uuid_str(job.entry_id)),
                use_revision: poll_rev,
                allow_username,
                secret,
            })
            .await;

        let borrowed: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        match resp {
            Ok(res) if (200..300).contains(&res.status) => {
                let rows = res
                    .payload
                    .get("data")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                Ok(json!({
                    "id": uuid_str(job.receipt_id),
                    "outcome": "succeeded",
                    "http_status": res.status,
                    "data": rows,
                }))
            }
            Ok(res) => Ok(json!({
                "id": uuid_str(job.receipt_id),
                "outcome": "failed",
                "http_status": res.status,
            })),
            Err(TransportError::HttpStatus { status, body }) => {
                let raw_detail = body
                    .filter(|b| !b.is_empty())
                    .unwrap_or_else(|| format!("HTTP request failed with status {status}."));
                let clean = scrub_detail(&raw_detail, &borrowed);
                Ok(json!({
                    "id": uuid_str(job.receipt_id),
                    "outcome": "failed",
                    "http_status": status,
                    "error_detail": clean,
                }))
            }
            Err(err) => Err(err.into()),
        }
    }

    async fn guest_release(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        receipt_id: Uuid,
    ) -> BrokerResult<Value> {
        let mut gs = self.state.lock();
        gs.prune();
        let Some(job) = gs.jobs.get_mut(&receipt_id) else {
            return Err(proto_err(
                ErrorCode::GuestJobUnavailable,
                "Guest job is missing, expired, or already released.",
            )
            .into());
        };
        if job.token_id != grant.id
            || job.revocation_generation != grant.revocation_generation
            || job.uid != caller.uid
            || job.os_sid != caller.os_sid
        {
            return Err(proto_err(ErrorCode::Revoked, "Guest job access was revoked.").into());
        }
        job.released = true;
        gs.jobs.remove(&receipt_id);
        Ok(json!({
            "id": uuid_str(receipt_id),
            "outcome": "released",
        }))
    }
}

/// Extracts the remote guest job identifier (`CaptureValue`) from a submit response's projected
/// `data` rows (`[{ "job_id": <val> }]`) or top-level `captured_id` / `job_id`.
fn extract_guest_job_id(payload: &Value) -> BrokerResult<CaptureValue> {
    let raw = payload
        .get("data")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|row| {
            row.get("job_id")
                .or_else(|| row.get("pid"))
                .or_else(|| row.get("id"))
        })
        .or_else(|| payload.get("captured_id"))
        .or_else(|| payload.get("job_id"))
        .ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidResponse,
                "Guest submit response did not return a job identifier.",
            )
        })?;

    if let Some(n) = raw.as_u64() {
        Ok(CaptureValue::Int(n))
    } else if let Some(s) = raw.as_str() {
        Ok(CaptureValue::Text(s.to_owned()))
    } else {
        Err(proto_err(
            ErrorCode::InvalidResponse,
            "Guest job identifier must be a positive integer or safe string.",
        )
        .into())
    }
}
