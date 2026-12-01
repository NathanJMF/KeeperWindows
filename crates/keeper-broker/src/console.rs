//! Interactive remote console coordinator (`console_open`, `console_view`, `console_input`,
//! `console_close`) backed by [`keeper_transports::contract::TransportBackend`] with bounded active
//! slots, reuse permits, PNG size/signature validation, and automatic background session reaper.

use keeper_core::contracts::{validate_console_inputs, ConsoleInputEvent, ConsoleOpenDescriptor};
use keeper_core::origin::Destination;
use keeper_core::protocol::{ErrorCode, CONSOLE_SECONDS, MAX_CONSOLE_REUSE_MINUTES};
use keeper_core::usage::CredentialUse;
use keeper_policy::{
    now_unix_secs, Attribution, BeginActivity, FinishActivity, Grant, GrantStore,
    GuestAutoApprovalKey, ReviewActionKey, ScopedAutoApprovalKey,
};
use keeper_transports::contract::{
    ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleViewRequest,
    SecretMaterial,
};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{protocol_error_to_json, BrokerResult};
use crate::scoped::{
    replace_origin_pin, resolve_target_vault, BrokerRequestContext, CallerIdentity,
    PendingPinCommit, ScopedBroker,
};
use crate::util::{
    encode_base64, opt_bool_field, opt_explicit_bool_field, opt_u64_field, opt_uuid_field,
    proto_err, reject_unknown_keys, req_uuid_field, uuid_str,
};

/// Maximum simultaneously open interactive consoles (`MAX_CONSOLES = 4`).
pub const MAX_CONSOLES: usize = 4;
/// Maximum cached console reuse permits (`MAX_REUSABLE_CONSOLES = 32`).
pub const MAX_REUSABLE_CONSOLES: usize = 32;
/// Maximum raw PNG screenshot payload allowed by MCP/CLI image guard (`700_000` bytes).
pub const MAX_CONSOLE_PNG_BYTES: usize = 700_000;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConsolePermitKey {
    token_id: Uuid,
    revocation_generation: u64,
    uid: i64,
    os_sid: Option<String>,
    vault_id: Uuid,
    entry_id: Uuid,
    origin: String,
}

#[derive(Debug, Clone)]
struct ConsolePermit {
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct ActiveConsole {
    id: Uuid,
    transport_id: String,
    token_id: Uuid,
    revocation_generation: u64,
    uid: i64,
    os_sid: Option<String>,
    vault_id: Uuid,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct ConsoleState {
    sessions: HashMap<Uuid, ActiveConsole>,
    permits: HashMap<ConsolePermitKey, ConsolePermit>,
    clock_offset: Duration,
}

impl ConsoleState {
    fn now(&self) -> Instant {
        Instant::now() + self.clock_offset
    }

    fn collect_expired(&mut self) -> Vec<ActiveConsole> {
        let now = self.now();
        self.permits.retain(|_, p| p.expires_at > now);
        let expired_ids: Vec<Uuid> = self
            .sessions
            .iter()
            .filter_map(|(&id, s)| (s.expires_at <= now).then_some(id))
            .collect();
        let mut out = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(s) = self.sessions.remove(&id) {
                out.push(s);
            }
        }
        out
    }
}

/// Coordinates lifecycle and rendering/input forwarding for isolated remote console sessions.
#[derive(Clone)]
pub struct ConsoleAccess {
    scoped: ScopedBroker,
    state: Arc<Mutex<ConsoleState>>,
}

impl ConsoleAccess {
    /// Creates a [`ConsoleAccess`] coordinator sharing `scoped`'s policy, vault, and transport state.
    pub fn new(scoped: ScopedBroker) -> Self {
        Self {
            scoped,
            state: Arc::new(Mutex::new(ConsoleState::default())),
        }
    }

    /// Advances the internal console TTL clock for deterministic expiration tests.
    pub fn advance_clock(&self, delta: Duration) {
        self.state.lock().clock_offset += delta;
    }

    /// Reaps any expired, revoked, or paused consoles and closes them in [`keeper_transports::contract::TransportBackend`].
    pub async fn reap_stale_sessions(&self) {
        let to_close: Vec<ActiveConsole> = {
            let mut cs = self.state.lock();
            let mut stale = cs.collect_expired();
            let st = self.scoped.lock_state();
            let invalid_ids: Vec<Uuid> = cs
                .sessions
                .iter()
                .filter_map(|(&cid, s)| {
                    let paused = st.workspace.paused;
                    let locked = st.workspace.session(s.vault_id).is_none();
                    let grant_ok = st.grants.get(s.token_id).is_some_and(|g| {
                        GrantStore::is_active(Some(g), now_unix_secs())
                            && g.revocation_generation == s.revocation_generation
                    });
                    (paused || locked || !grant_ok).then_some(cid)
                })
                .collect();
            for cid in invalid_ids {
                if let Some(s) = cs.sessions.remove(&cid) {
                    stale.push(s);
                }
            }
            stale
        };

        for session in to_close {
            let _ = self
                .scoped
                .transport_backend()
                .console_close(ConsoleCloseRequest {
                    console_id: session.transport_id,
                })
                .await;
        }
    }

    /// Dispatches `console_open`, `console_view`, `console_input`, or `console_close` and returns
    /// serialized wire JSON.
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

        self.reap_stale_sessions().await;

        match env.operation {
            "console_open" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "vault",
                        "entry",
                        "request",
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
                let req_desc = env.obj.get("request").cloned().ok_or_else(|| {
                    proto_err(ErrorCode::InvalidRequest, "request descriptor is required.")
                })?;
                let has_reuse = env.obj.contains_key("reuse_minutes");
                let reuse_minutes = match opt_u64_field(env.obj, "reuse_minutes")? {
                    Some(m) if m <= MAX_CONSOLE_REUSE_MINUTES => Some(m),
                    Some(_) => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "reuse_minutes exceeds maximum allowed console reuse window.",
                        )
                        .into())
                    }
                    None => None,
                };
                self.open_console(
                    grant,
                    vault_id,
                    entry_id,
                    req_desc,
                    req_val,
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
            "console_view" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "console",
                        "image",
                        "status_only",
                        "context",
                    ],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    true,
                )?;
                let console_id = req_uuid_field(env.obj, "console")?;
                let status_only = opt_bool_field(env.obj, "status_only", false)?;
                let image = match opt_explicit_bool_field(env.obj, "image")? {
                    Some(img) => {
                        if img == status_only {
                            return Err(proto_err(
                                ErrorCode::InvalidRequest,
                                "image and status_only cannot be set to the same value.",
                            )
                            .into());
                        }
                        img
                    }
                    None => !status_only,
                };
                self.view_console(&grant, &ctx.caller, console_id, image, status_only)
                    .await
            }
            "console_input" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "console",
                        "events",
                        "context",
                    ],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    true,
                )?;
                let console_id = req_uuid_field(env.obj, "console")?;
                let raw_events =
                    env.obj
                        .get("events")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            proto_err(ErrorCode::InvalidRequest, "events must be a JSON array.")
                        })?;
                let parsed_events: Vec<ConsoleInputEvent> =
                    serde_json::from_value(Value::Array(raw_events.clone())).map_err(|e| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            format!("Invalid console input event: {e}"),
                        )
                    })?;
                validate_console_inputs(&parsed_events)
                    .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
                let normalized_events: Vec<Value> = parsed_events
                    .into_iter()
                    .map(|ev| serde_json::to_value(ev).unwrap_or(Value::Null))
                    .collect();
                self.input_console(&grant, &ctx.caller, console_id, normalized_events)
                    .await
            }
            "console_close" => {
                reject_unknown_keys(
                    env.obj,
                    &["version", "operation", "token", "console", "context"],
                )?;
                let grant = self.scoped.require_active_grant(
                    &ctx.caller,
                    env.token.as_deref(),
                    true,
                    false,
                )?;
                let console_id = req_uuid_field(env.obj, "console")?;
                self.close_console(&grant, &ctx.caller, console_id).await
            }
            other => Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported console operation: {other}."),
            )
            .into()),
        }
    }

    /// Opens a console session (also callable by [`crate::workflow::WorkflowAccess`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn open_console(
        &self,
        grant: Grant,
        vault_id: Uuid,
        entry_id: Uuid,
        descriptor: Value,
        raw_req: &Value,
        reuse_minutes: Option<u64>,
        approved_step: bool,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let parsed: ConsoleOpenDescriptor =
            serde_json::from_value(descriptor.clone()).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid console descriptor: {e}"),
                )
            })?;
        let validated = parsed
            .validate()
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        let origin_url = Destination::parse_https_origin(&validated.origin)?.url();
        let requested_pin = validated.certificate_sha256.clone();
        let needs_https_body = true;
        let normalized_descriptor = serde_json::to_value(&validated)
            .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid console descriptor."))?;

        {
            let mut cs = self.state.lock();
            let _ = cs.collect_expired();
            if cs.sessions.len() >= MAX_CONSOLES {
                return Err(proto_err(
                    ErrorCode::Busy,
                    "Maximum active consoles open; close an existing console first.",
                )
                .into());
            }
        }

        let (
            reg_name,
            pinned_certs,
            prompt_cert,
            pending_pin,
            console_reuse_enabled,
            console_first_auto,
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
                    "Token does not approve console access for this entry/origin.",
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
                .guest_auto_approval_enabled(GuestAutoApprovalKey::ConsoleOpen);
            let first_auto = reuse_enabled
                && need_cert_prompt.is_none()
                && !st.workspace.requires_review(ReviewActionKey::UseHttps)
                && !st.workspace.requires_review(ReviewActionKey::ReadResults)
                && st
                    .workspace
                    .scoped_auto_approval_enabled(ScopedAutoApprovalKey::GuestFirstUse);

            (
                reg_name,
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

        let vid_str = uuid_str(vault_id);
        let eid_str = uuid_str(entry_id);
        let tok_str = uuid_str(grant.id);
        let event_id = {
            let st = self.scoped.lock_state();
            st.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "Open console",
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

        let permit_key = ConsolePermitKey {
            token_id: grant.id,
            revocation_generation: grant.revocation_generation,
            uid: ctx.caller.uid,
            os_sid: ctx.caller.os_sid.clone(),
            vault_id,
            entry_id,
            origin: origin_url.clone(),
        };
        let mut reuse_expires_in: Option<i64> = if console_reuse_enabled {
            let mut cs = self.state.lock();
            let _ = cs.collect_expired();
            let now = cs.now();
            cs.permits
                .get(&permit_key)
                .map(|p| p.expires_at.saturating_duration_since(now).as_secs() as i64)
        } else {
            None
        };

        if !approved_step && !console_first_auto && reuse_expires_in.is_none() {
            let req_mins = if console_reuse_enabled {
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
                    "Open interactive console".to_owned(),
                    vec![format!("Interactive console at {origin_url}")],
                    Some(origin_url.clone()),
                    |t| {
                        t.opens_console = true;
                        t.reuse_minutes = req_mins;
                    },
                )
                .await;
            if let Err(err) = approval_res {
                let err_detail = err.to_string();
                let st = self.scoped.lock_state();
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
            if console_reuse_enabled {
                if let Some(mins) = reuse_minutes {
                    let ttl_secs = (mins * 60) as i64;
                    let mut cs = self.state.lock();
                    if mins > 0 && cs.permits.len() < MAX_REUSABLE_CONSOLES {
                        let now = cs.now();
                        cs.permits.insert(
                            permit_key,
                            ConsolePermit {
                                expires_at: now + Duration::from_secs(mins * 60),
                            },
                        );
                    }
                    reuse_expires_in = Some(ttl_secs);
                }
            }
        } else if console_reuse_enabled && reuse_minutes.is_some() && reuse_expires_in.is_none() {
            reuse_expires_in = Some((reuse_minutes.unwrap_or(0) * 60) as i64);
        }

        {
            let st = self.scoped.lock_state();
            st.activity.authorize(event_id, "Approved")?;
            st.activity.dispatched(event_id)?;
        }

        let secret: SecretMaterial = self
            .scoped
            .load_secret_material(vault_id, entry_id, false, secrets_out)
            .await?;
        self.scoped
            .check_params_against_secrets(raw_req, secrets_out)?;

        let console_uuid = Uuid::new_v4();
        let console_uuid_str = uuid_str(console_uuid);
        let resp = self
            .scoped
            .transport_backend()
            .console_open(ConsoleOpenRequest {
                console_id: console_uuid_str.clone(),
                origin: origin_url,
                certificate_sha256: requested_pin,
                pinned_certificates: pinned_certs,
                descriptor: normalized_descriptor,
                reuse_minutes,
                session_key: Some(tok_str),
                secret,
            })
            .await;

        let resp = match resp {
            Ok(r) => {
                // Persist TLS pin ONLY AFTER the console transport connected and verified the peer.
                self.scoped
                    .commit_verified_tls_pin(pending_pin.as_ref(), None);
                r
            }
            Err(err) => {
                let err_detail = err.to_string();
                let st = self.scoped.lock_state();
                let _ = st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };

        let transport_id = if resp.console_id.is_empty() {
            console_uuid_str.clone()
        } else {
            resp.console_id
        };
        {
            let mut cs = self.state.lock();
            let now = cs.now();
            cs.sessions.insert(
                console_uuid,
                ActiveConsole {
                    id: console_uuid,
                    transport_id,
                    token_id: grant.id,
                    revocation_generation: grant.revocation_generation,
                    uid: ctx.caller.uid,
                    os_sid: ctx.caller.os_sid.clone(),
                    vault_id,
                    expires_at: now + Duration::from_secs(CONSOLE_SECONDS),
                },
            );
        }

        // Background watcher that reaps expired/revoked consoles when idle.
        self.spawn_watcher(console_uuid);

        {
            let st = self.scoped.lock_state();
            st.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    ..Default::default()
                },
            )?;
        }

        let mut map = Map::new();
        map.insert("console".to_owned(), Value::String(console_uuid_str));
        map.insert(
            "expires_in".to_owned(),
            Value::Number(CONSOLE_SECONDS.into()),
        );
        if reuse_minutes.is_some() {
            map.insert(
                "reuse_expires_in".to_owned(),
                Value::Number(reuse_expires_in.unwrap_or(0).into()),
            );
        }
        Ok(Value::Object(map))
    }

    fn spawn_watcher(&self, console_id: Uuid) {
        let access = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                access.reap_stale_sessions().await;
                if !access.state.lock().sessions.contains_key(&console_id) {
                    break;
                }
            }
        });
    }

    fn lookup_owned_console(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        console_id: Uuid,
    ) -> BrokerResult<ActiveConsole> {
        let mut cs = self.state.lock();
        let _ = cs.collect_expired();
        let Some(sess) = cs.sessions.get(&console_id).cloned() else {
            return Err(proto_err(
                ErrorCode::ConsoleClosed,
                "Console session is closed or expired.",
            )
            .into());
        };
        if sess.token_id != grant.id
            || sess.revocation_generation != grant.revocation_generation
            || sess.uid != caller.uid
            || sess.os_sid != caller.os_sid
        {
            return Err(proto_err(ErrorCode::Revoked, "Console access was revoked.").into());
        }
        Ok(sess)
    }

    /// Reads the current status (`status_only=true`) or PNG framebuffer (`status_only=false`).
    pub async fn view_console(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        console_id: Uuid,
        image: bool,
        status_only: bool,
    ) -> BrokerResult<Value> {
        let sess = self.lookup_owned_console(grant, caller, console_id)?;
        let resp = self
            .scoped
            .transport_backend()
            .console_view(ConsoleViewRequest {
                console_id: sess.transport_id,
                image,
                status_only,
            })
            .await?;

        let width = resp.width.clamp(1, 2048);
        let height = resp.height.clamp(1, 1536);

        if status_only {
            return Ok(json!({
                "width": width,
                "height": height,
                "changed": resp.changed.unwrap_or(false),
            }));
        }

        let Some(png) = resp.png_bytes else {
            return Err(proto_err(
                ErrorCode::ConsoleFailed,
                "Console did not return PNG image bytes.",
            )
            .into());
        };
        if !png.starts_with(PNG_MAGIC) || png.len() > MAX_CONSOLE_PNG_BYTES {
            return Err(proto_err(
                ErrorCode::InvalidResponse,
                "Console PNG screenshot failed magic header or size bounds.",
            )
            .into());
        }
        let scale = match resp.scale {
            1 | 2 | 4 | 8 => resp.scale,
            _ => 1,
        };
        let b64 = encode_base64(&png);
        Ok(json!({
            "width": width,
            "height": height,
            "png_base64": b64,
            "scale": scale,
        }))
    }

    /// Sends validated key/pointer input events to an active console session.
    pub async fn input_console(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        console_id: Uuid,
        events: Vec<Value>,
    ) -> BrokerResult<Value> {
        let sess = self.lookup_owned_console(grant, caller, console_id)?;
        let _resp = self
            .scoped
            .transport_backend()
            .console_input(ConsoleInputRequest {
                console_id: sess.transport_id,
                events,
            })
            .await?;
        Ok(json!({ "outcome": "succeeded" }))
    }

    /// Closes an active console session and releases its transport resources.
    pub async fn close_console(
        &self,
        grant: &Grant,
        caller: &CallerIdentity,
        console_id: Uuid,
    ) -> BrokerResult<Value> {
        let sess = self.lookup_owned_console(grant, caller, console_id)?;
        self.state.lock().sessions.remove(&sess.id);
        let _ = self
            .scoped
            .transport_backend()
            .console_close(ConsoleCloseRequest {
                console_id: sess.transport_id,
            })
            .await?;
        Ok(json!({ "outcome": "succeeded" }))
    }
}
