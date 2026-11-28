//! Guest execution coordinator (`guest_run`, `guest_status`, `guest_release`) with bounded
//! per-token/global active job tracking, reuse permits, SQLite write receipt coordination, and
//! secret-scrubbed status polling.

use keeper_core::json_guard::canonical_json_ascii;
use keeper_core::origin::Destination;
use keeper_core::protocol::{CONSOLE_SECONDS, ErrorCode, MAX_GUEST_REUSE_MINUTES, MAX_GUEST_TEXT};
use keeper_core::usage::{CredentialUse, HttpMethod, UsageDescriptor};
use keeper_policy::{Attribution, BeginActivity, ClaimOutcome, FinishActivity, Grant, GrantStore, now_unix_secs};
use keeper_transports::contract::{HttpsResultRequest, SecretMaterial};
use parking_lot::Mutex;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{BrokerResult, protocol_error_to_json};
use crate::scoped::{
    BrokerRequestContext, CallerIdentity, ScopedBroker, resolve_target_vault,
    usage_requests_https_body,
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
    generation: u64,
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
    generation: u64,
    uid: i64,
    os_sid: Option<String>,
    vault_id: Uuid,
    entry_id: Uuid,
    origin: String,
    certificate_sha256: Option<String>,
    pinned_certificates: Vec<(String, String)>,
    descriptor: Value,
    outcome: String,
    http_status: Option<u16>,
    data: Option<Value>,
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
        self.jobs.retain(|_, job| !job.released && job.expires_at > now);
        self.permits.retain(|_, p| (p.expires_at + p.clock_offset) > now);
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
        secrets_out.extend(env.secrets.clone());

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
                let grant =
                    self.scoped
                        .require_active_grant(&ctx.caller, env.token.as_deref(), true, true)?;
                let explicit_vault = opt_uuid_field(env.obj, "vault")?;
                let vault_id = {
                    let st = self.scoped.lock_state();
                    resolve_target_vault(&st.workspace, &grant, explicit_vault)?
                };
                let entry_id = req_uuid_field(env.obj, "entry")?;
                let receipt_id = req_uuid_field(env.obj, "receipt")?;
                let command = req_nonempty_str(env.obj, "command")?.to_owned();
                if command.len() > MAX_GUEST_TEXT || command.chars().any(|c| c == '\0' || c.is_control()) {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Invalid guest command text.",
                    )
                    .into());
                }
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
                    proto_err(ErrorCode::InvalidRequest, "workflow descriptor is required.")
                })?;
                self.run_guest(
                    grant,
                    vault_id,
                    entry_id,
                    receipt_id,
                    workflow_val,
                    command,
                    if has_reuse { Some(reuse_minutes.unwrap_or(0)) } else { None },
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
                let grant =
                    self.scoped
                        .require_active_grant(&ctx.caller, env.token.as_deref(), true, false)?;
                let receipt_id = req_uuid_field(env.obj, "receipt")?;
                self.guest_status(&grant, &ctx.caller, receipt_id, secrets_out)
                    .await
            }
            "guest_release" => {
                reject_unknown_keys(
                    env.obj,
                    &["version", "operation", "token", "receipt", "context"],
                )?;
                let grant =
                    self.scoped
                        .require_active_grant(&ctx.caller, env.token.as_deref(), true, false)?;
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
        command: String,
        reuse_minutes: Option<u64>,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let usage: UsageDescriptor = serde_json::from_value(workflow_val.clone()).map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Invalid guest workflow descriptor: {e}"),
            )
        })?;
        usage.validate()?;
        let UsageDescriptor::HttpsResults {
            ref origin,
            ref certificate_sha256,
            ref request,
            ..
        } = usage
        else {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "guest_run workflow must be an https_results descriptor.",
            )
            .into());
        };
        if !matches!(request.method, None | Some(HttpMethod::Post | HttpMethod::Put)) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "guest_run workflow must use POST or PUT.",
            )
            .into());
        }
        let origin_url = Destination::parse_https_origin(origin)?.url();
        let requested_pin = certificate_sha256.clone();

        // Enforce active capacity bounds before claiming receipt/secrets.
        {
            let mut gs = self.state.lock();
            gs.prune();
            if gs.jobs.len() >= MAX_GUEST_JOBS {
                return Err(proto_err(
                    ErrorCode::Busy,
                    "Maximum active guest jobs reached.",
                )
                .into());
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
        let needs_https_body = usage_requests_https_body(&usage, false);
        let (reg_name, current_rev, mut pinned_certs, prompt_cert, expected_pins, guest_auto) = {
            let mut st = self.scoped.lock_state();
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
                    ErrorCode::Declined,
                    "Token does not approve guest https_results access for this entry/origin.",
                )
                .into());
            }
            if let Some(ref curr_rev) = rev {
                let rev_ok = grant.scope.iter().any(|s| {
                    s.vault == vault_id
                        && s.entry == Some(entry_id)
                        && s.uses.contains(&CredentialUse::HttpsResults)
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
            let mut need_cert_prompt = None;
            let mut expected = Vec::new();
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
                if changed {
                    return Err(proto_err(
                        ErrorCode::Revoked,
                        "Approved TLS certificate changed.",
                    )
                    .into());
                }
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
                    expected = auto_pins;
                    if auto_ok {
                        st.grants.trust_result_certificate(
                            grant.id,
                            grant.generation,
                            vault_id,
                            entry_id,
                            curr_rev_str,
                            &origin_url,
                            fp,
                            &expected,
                            now_unix_secs(),
                        )?;
                        pins_vec.push((origin_url.clone(), fp.clone()));
                    } else {
                        need_cert_prompt = Some(fp.clone());
                    }
                } else {
                    expected = pins;
                }
            }

            let guest_auto = st.workspace.guest_auto_approval_enabled("guest_run")
                && !st.workspace.requires_review("guest_run");
            (reg_name, rev, pins_vec, need_cert_prompt, expected, guest_auto)
        };

        if let Some(fp) = prompt_cert {
            self.scoped
                .request_owner_approval(
                    ctx,
                    &grant,
                    attribution,
                    "Trust certificate".to_owned(),
                    vec![format!("Trust TLS certificate {fp} for {origin_url}")],
                    Some(origin_url.clone()),
                    |t| t.trusts_certificate = true,
                )
                .await?;
            let now = now_unix_secs();
            let mut st = self.scoped.lock_state();
            st.grants.trust_result_certificate(
                grant.id,
                grant.generation,
                vault_id,
                entry_id,
                current_rev.as_deref().unwrap_or(""),
                &origin_url,
                &fp,
                &expected_pins,
                now,
            )?;
            pinned_certs.push((origin_url.clone(), fp));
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

        // Check cached reuse permit or prompt owner.
        let permit_key = GuestPermitKey {
            token_id: grant.id,
            generation: grant.generation,
            uid: ctx.caller.uid,
            os_sid: ctx.caller.os_sid.clone(),
            vault_id,
            entry_id,
            origin: origin_url.clone(),
        };
        let mut reuse_expires_in: Option<i64> = {
            let mut gs = self.state.lock();
            gs.prune();
            let now = gs.now();
            gs.permits.get(&permit_key).map(|p| {
                ((p.expires_at + p.clock_offset).saturating_duration_since(now)).as_secs() as i64
            })
        };

        let needs_prompt = !guest_auto && reuse_expires_in.is_none();
        if needs_prompt {
            let req_mins = reuse_minutes.unwrap_or(0) as u32;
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
                let _ = st.activity.advance_write(
                    &tok_str,
                    &rec_str,
                    "pending",
                    "not_sent",
                    None,
                    None,
                );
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
        } else if reuse_minutes.is_some() && reuse_expires_in.is_none() {
            reuse_expires_in = Some((reuse_minutes.unwrap_or(0) * 60) as i64);
        }

        {
            let st = self.scoped.lock_state();
            st.activity.authorize(event_id, "Approved")?;
            st.activity.advance_write(
                &tok_str,
                &rec_str,
                "pending",
                "dispatching",
                None,
                None,
            )?;
            st.activity.dispatched(event_id)?;
        }

        let secret: SecretMaterial = self
            .scoped
            .load_secret_material(vault_id, entry_id, false, secrets_out)
            .await?;

        let mut dispatch_desc = workflow_val;
        if let Some(obj) = dispatch_desc.as_object_mut() {
            obj.insert("command".to_owned(), Value::String(command));
            obj.insert("receipt".to_owned(), Value::String(rec_str.clone()));
        }

        let resp = self
            .scoped
            .transport_backend()
            .https_results(HttpsResultRequest {
                origin: origin_url.clone(),
                certificate_sha256: requested_pin.clone(),
                pinned_certificates: pinned_certs.clone(),
                descriptor: dispatch_desc.clone(),
                upload: None,
                session_cache_key: Some(tok_str.clone()),
                secret,
            })
            .await;

        let borrowed: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        match resp {
            Ok(res) if (200..300).contains(&res.status) => {
                let wire_outcome = if res.payload.get("acknowledged").and_then(Value::as_bool) == Some(true) {
                    "acknowledged"
                } else {
                    "succeeded"
                };
                let data = res.payload.get("data").cloned();
                {
                    let st = self.scoped.lock_state();
                    st.activity.advance_write(
                        &tok_str,
                        &rec_str,
                        "dispatching",
                        wire_outcome,
                        Some(res.status as i64),
                        res.payload.get("captured_id"),
                    )?;
                    st.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: if wire_outcome == "acknowledged" {
                                "Acknowledged"
                            } else {
                                "Succeeded"
                            },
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
                            generation: grant.generation,
                            uid: ctx.caller.uid,
                            os_sid: ctx.caller.os_sid.clone(),
                            vault_id,
                            entry_id,
                            origin: origin_url,
                            certificate_sha256: requested_pin,
                            pinned_certificates: pinned_certs,
                            descriptor: dispatch_desc,
                            outcome: wire_outcome.to_owned(),
                            http_status: Some(res.status),
                            data,
                            expires_at: now + Duration::from_secs(GUEST_JOB_SECONDS),
                            released: false,
                        },
                    );
                }
                let mut map = Map::new();
                map.insert("id".to_owned(), Value::String(rec_str));
                map.insert("outcome".to_owned(), Value::String(wire_outcome.to_owned()));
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
            || job.generation != grant.generation
            || job.uid != caller.uid
            || job.os_sid != caller.os_sid
        {
            return Err(proto_err(ErrorCode::Revoked, "Guest job access was revoked.").into());
        }

        // If already terminal with cached data, return directly; if acknowledged/pending, poll transport.
        if job.outcome == "succeeded" {
            return Ok(json!({
                "id": uuid_str(job.receipt_id),
                "outcome": "succeeded",
                "http_status": job.http_status.unwrap_or(200),
                "data": job.data.unwrap_or_else(|| Value::Array(Vec::new())),
            }));
        }
        if job.outcome == "failed" {
            return Ok(json!({
                "id": uuid_str(job.receipt_id),
                "outcome": "failed",
                "http_status": job.http_status.unwrap_or(500),
            }));
        }

        let secret = self
            .scoped
            .load_secret_material(job.vault_id, job.entry_id, false, secrets_out)
            .await?;
        let mut status_desc = job.descriptor.clone();
        if let Some(obj) = status_desc.as_object_mut() {
            obj.insert("status_poll".to_owned(), Value::Bool(true));
            obj.insert("receipt".to_owned(), Value::String(uuid_str(job.receipt_id)));
        }
        let resp = self
            .scoped
            .transport_backend()
            .https_results(HttpsResultRequest {
                origin: job.origin.clone(),
                certificate_sha256: job.certificate_sha256.clone(),
                pinned_certificates: job.pinned_certificates.clone(),
                descriptor: status_desc,
                upload: None,
                session_cache_key: Some(uuid_str(grant.id)),
                secret,
            })
            .await?;

        if (200..300).contains(&resp.status) {
            let rows = resp
                .payload
                .get("data")
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new()));
            let mut gs = self.state.lock();
            if let Some(tracked) = gs.jobs.get_mut(&receipt_id) {
                tracked.outcome = "succeeded".to_owned();
                tracked.http_status = Some(resp.status);
                tracked.data = Some(rows.clone());
            }
            Ok(json!({
                "id": uuid_str(receipt_id),
                "outcome": "succeeded",
                "http_status": resp.status,
                "data": rows,
            }))
        } else {
            Ok(json!({
                "id": uuid_str(receipt_id),
                "outcome": "failed",
                "http_status": resp.status,
            }))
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
            || job.generation != grant.generation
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
